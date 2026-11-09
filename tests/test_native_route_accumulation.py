from openhound_aws.permissions.catalog import ACTION_TO_PROJECTION
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    empty_condition_evidence,
)
from openhound_aws.permissions.native_evaluation import (
    _account_rows,
    _AccountResultStore,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.types import EvaluatedIdentityRoute

ACCOUNT_ID = "111111111111"


def _route(
    action: str,
    resource_type: str,
    *,
    suffix: str,
    evidence: ConditionEvidence | None = None,
    evaluation_suffix: str | None = None,
) -> EvaluatedIdentityRoute:
    return EvaluatedIdentityRoute(
        principal_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/principal-{suffix}",
        principal_account_id=ACCOUNT_ID,
        action=action,
        evaluation_arn=(
            f"arn:aws:test::{ACCOUNT_ID}:evaluation/{evaluation_suffix or suffix}"
        ),
        evaluation_account_id=ACCOUNT_ID,
        evaluation_resource_type=resource_type,
        output_arn=f"arn:aws:test::{ACCOUNT_ID}:resource/{suffix}",
        output_account_id=ACCOUNT_ID,
        output_resource_type=resource_type,
        resource_has_policy=False,
        condition_evidence=evidence or empty_condition_evidence(),
    )


def test_streamed_account_accumulation_consolidates_native_routes() -> None:
    conditional = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="conditional",
        condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
    )
    routes = [
        _route("iam:CreateUser", "iam:user", suffix="identity"),
        _route("sts:AssumeRole", "iam:role", suffix="role"),
        _route("eks:CreateAccessEntry", "eks:cluster", suffix="eks"),
        _route("kms:Decrypt", "kms:key", suffix="kms"),
        _route(
            "lambda:InvokeFunction",
            "lambda:function",
            suffix="lambda",
            evidence=conditional,
            evaluation_suffix="conditional",
        ),
        _route(
            "lambda:InvokeFunction",
            "lambda:function",
            suffix="lambda",
            evaluation_suffix="unconditional",
        ),
        _route(
            "lambda:UpdateFunctionCode",
            "lambda:function",
            suffix="lambda",
        ),
        _route("ec2:StartInstances", "ec2:instance", suffix="ec2"),
        _route("ssm:GetParameter", "ssm:parameter", suffix="ssm"),
        _route(
            "s3:GetObject",
            "s3:bucket",
            suffix="s3",
            evidence=conditional,
            evaluation_suffix="object-a",
        ),
        _route(
            "s3:GetObject",
            "s3:bucket",
            suffix="s3",
            evidence=conditional,
            evaluation_suffix="object-b",
        ),
    ]
    accumulator = _AccountResultStore(None)
    for route in routes:
        accumulator.add(route, consumer="primary")
        if route.action in PRINCIPAL_EVALUATION_ACTIONS:
            accumulator.add(route, consumer="principal")

    actual = _account_rows(ACCOUNT_ID, accumulator)
    expected_actions = {route.action for route in routes}
    assert {row[2] for row in actual.all} == expected_actions
    assert len(actual.all) == len(expected_actions)
    assert {row[2] for row in actual.standard} == {
        route.action
        for route in routes
        if ACTION_TO_PROJECTION[route.action] == PermissionProjection.STANDARD
    }
    assert {row[2] for row in actual.principal} == (
        expected_actions & PRINCIPAL_EVALUATION_ACTIONS
    )
    assert {row[2] for row in actual.eks} == (
        expected_actions & EKS_COMPOSITION_ACTIONS
    )
    assert {row[2] for row in actual.role} == {"sts:AssumeRole"}
    assert {row[2] for row in actual.kms} == {"kms:Decrypt"}
    assert {row[2] for row in actual.lambda_} == {
        "lambda:InvokeFunction",
        "lambda:UpdateFunctionCode",
    }
    assert {row[2] for row in actual.ec2} == {"ec2:StartInstances"}
    assert {row[2] for row in actual.ssm} == {"ssm:GetParameter"}

    lambda_row = actual.lambda_[0]
    assert not ConditionEvidence.from_json(lambda_row[7])
    assert len(actual.s3) == 2
    assert {row.evaluation_arn for row in actual.s3} == {
        f"arn:aws:test::{ACCOUNT_ID}:evaluation/object-a",
        f"arn:aws:test::{ACCOUNT_ID}:evaluation/object-b",
    }


def test_lambda_rows_are_owned_by_their_primary_projection() -> None:
    accumulator = _AccountResultStore(None)
    for route in (
        _route(
            "lambda:CreateFunction",
            "lambda:function",
            suffix="create",
        ),
        _route(
            "lambda:InvokeFunction",
            "lambda:function",
            suffix="invoke",
        ),
    ):
        accumulator.add(route, consumer="primary")

    rows = _account_rows(ACCOUNT_ID, accumulator)

    assert {row[2] for row in rows.standard} == {"lambda:CreateFunction"}
    assert {row[2] for row in rows.lambda_} == {"lambda:InvokeFunction"}


def test_large_condition_payloads_do_not_accumulate_a_row_count_sized_buffer() -> None:
    import tracemalloc

    from openhound_aws.permissions.evidence import ConditionPath, ConditionScope

    alternatives = tuple(
        ConditionEvidence.from_scope(
            evaluation_type="identity",
            evaluation_scope="policy",
            statement_id=f"S{i}",
            condition={"StringEquals": {"aws:SourceVpce": str(i)}},
        )
        .any_of[0]
        .all_of[0]
        .alternatives[0]
        for i in range(800)
    )
    evidence = ConditionEvidence(
        any_of=(
            ConditionPath(
                all_of=(
                    ConditionScope(
                        evaluation_type="identity",
                        evaluation_scope="policy",
                        alternatives=alternatives,
                    ),
                )
            ),
        )
    )
    store = _AccountResultStore(None)
    tracemalloc.start()
    try:
        for index in range(1000):
            store.add(
                _route(
                    "lambda:InvokeFunction",
                    "lambda:function",
                    suffix=str(index),
                    evidence=evidence,
                ),
                consumer="primary",
            )
        _, peak = tracemalloc.get_traced_memory()
        assert peak < 64 * 1024**2, (
            "serialized condition payloads accumulated outside DuckDB"
        )
        rows = _account_rows(ACCOUNT_ID, store)
        assert len(rows.lambda_) == 1000
    finally:
        tracemalloc.stop()
