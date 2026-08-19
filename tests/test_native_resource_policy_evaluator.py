from dlt.common import json
from openhound_aws.native_policy_evaluator import (
    ALLOWED,
    CONDITIONAL,
    DENIED,
    NO_PROGRAM,
    RESOURCE_EVIDENCE,
    SOURCE_EVIDENCE,
    NativeEvaluator,
)

PRINCIPAL_ARN = "arn:aws:iam::111111111111:user/alice"
RESOURCE_ARN = "arn:aws:example:us-east-1:111111111111:widget/example"
ACTION = "example:ReadWidget"


def _statement(
    effect: str,
    *,
    principal: str = PRINCIPAL_ARN,
    condition: dict | None = None,
) -> dict:
    statement = {
        "Effect": effect,
        "Principal": {"AWS": principal},
        "Action": ACTION,
        "Resource": RESOURCE_ARN,
    }
    if condition is not None:
        statement["Condition"] = condition
    return {
        "evaluation_type": "resource_policy",
        "evaluation_scope": RESOURCE_ARN,
        "statement_id": f"statement:{effect}:{bool(condition)}",
        "policy_identifier": RESOURCE_ARN,
        "policy_version": "2012-10-17",
        "statement": statement,
    }


def _principal_program(*, boundary: tuple[dict, ...] = ()) -> str:
    return json.dumps(
        {
            "principal_arn": PRINCIPAL_ARN,
            "has_boundary": bool(boundary),
            "context": {
                "values": {
                    "aws:principalaccount": ["111111111111"],
                    "aws:principalarn": [PRINCIPAL_ARN],
                }
            },
            "identity": [],
            "boundary": boundary,
        }
    )


def _resource_program(
    *statements: dict,
    authorization_sources: tuple[dict, ...] = (),
) -> str:
    return json.dumps(
        {
            "arn": RESOURCE_ARN,
            "account_id": "111111111111",
            "resource_type": "example:widget",
            "context": {"values": {}},
            "resource_policies": statements,
            "authorization_sources": authorization_sources,
        }
    )


def _evaluate(
    *statements: dict,
    require_boundary_allow: bool = False,
    authorization_sources: tuple[dict, ...] = (),
    authorization_source_id: int = NO_PROGRAM,
    require_resource_policy_allow: bool = True,
) -> tuple[bytes, list[tuple[int, list]]]:
    evaluator = NativeEvaluator([_principal_program()], [])
    return evaluator.evaluate_resource_batch_actions(
        [
            _resource_program(
                *statements,
                authorization_sources=authorization_sources,
            )
        ],
        [0],
        [ACTION],
        [0],
        [NO_PROGRAM],
        [NO_PROGRAM],
        [authorization_source_id],
        [False],
        [True],
        [require_resource_policy_allow],
        [require_boundary_allow],
    )


def test_resource_policy_evaluation_is_service_independent() -> None:
    states, evidence = _evaluate(_statement("Allow"))

    assert states == bytes([ALLOWED])
    assert evidence == []


def test_resource_policy_allow_does_not_require_resource_selector() -> None:
    statement = _statement("Allow")
    statement["statement"].pop("Resource")

    states, evidence = _evaluate(statement)

    assert states == bytes([ALLOWED])
    assert evidence == []


def test_resource_policy_requires_a_matching_principal_allow() -> None:
    states, _ = _evaluate(
        _statement(
            "Allow",
            principal="arn:aws:iam::111111111111:user/bob",
        )
    )

    assert states == bytes([DENIED])


def test_independent_authorization_source_returns_sparse_condition_evidence() -> None:
    source = {
        "evaluation_type": "example_source",
        "evaluation_scope": RESOURCE_ARN,
        "statement_id": "source:1",
        "policy_identifier": None,
        "policy_version": None,
        "has_condition": True,
        "statement": {
            "Effect": "Allow",
            "Condition": {"ExampleConstraint": {"key": "value"}},
        },
    }

    states, evidence = _evaluate(
        authorization_sources=(source,),
        authorization_source_id=0,
        require_resource_policy_allow=False,
    )

    assert states == bytes([CONDITIONAL])
    assert evidence == [(0, [([(SOURCE_EVIDENCE, 0, False)], [])])]


def test_unconditional_authorization_source_needs_no_evidence() -> None:
    source = {
        "evaluation_type": "example_source",
        "evaluation_scope": RESOURCE_ARN,
        "statement_id": "source:1",
        "policy_identifier": None,
        "policy_version": None,
        "has_condition": False,
        "statement": {"Effect": "Allow", "Condition": None},
    }

    states, evidence = _evaluate(
        authorization_sources=(source,),
        authorization_source_id=0,
        require_resource_policy_allow=False,
    )

    assert states == bytes([ALLOWED])
    assert evidence == []


def test_independent_authorization_source_still_obeys_resource_policy_deny() -> None:
    source = {
        "evaluation_type": "example_source",
        "evaluation_scope": RESOURCE_ARN,
        "statement_id": "source:1",
        "policy_identifier": None,
        "policy_version": None,
        "has_condition": False,
        "statement": {"Effect": "Allow", "Condition": None},
    }

    states, evidence = _evaluate(
        _statement("Deny"),
        authorization_sources=(source,),
        authorization_source_id=0,
        require_resource_policy_allow=False,
    )

    assert states == bytes([DENIED])
    assert evidence == []


def test_resource_policy_explicit_deny_precedes_allow() -> None:
    states, _ = _evaluate(_statement("Allow"), _statement("Deny"))

    assert states == bytes([DENIED])


def test_resource_policy_returns_sparse_condition_evidence() -> None:
    states, evidence = _evaluate(
        _statement("Allow"),
        _statement(
            "Deny",
            condition={"StringEquals": {"aws:UnknownValue": "blocked"}},
        ),
    )

    assert states == bytes([CONDITIONAL])
    assert evidence[0][0] == 0
    required, alternatives = evidence[0][1][0]
    assert required == [(RESOURCE_EVIDENCE, 1, False)]
    assert alternatives == []


def test_resource_policy_boundary_mode_is_ignored_without_a_boundary() -> None:
    states, _ = _evaluate(
        _statement("Allow"),
        require_boundary_allow=True,
    )

    assert states == bytes([ALLOWED])


def test_resource_policy_boundary_mode_requires_an_attached_boundary_allow() -> None:
    boundary = _statement("Allow")
    boundary["statement"].pop("Principal")
    boundary["statement"]["Action"] = "example:DifferentAction"
    evaluator = NativeEvaluator([_principal_program(boundary=(boundary,))], [])

    states, _ = evaluator.evaluate_resource_batch_actions(
        [_resource_program(_statement("Allow"))],
        [0],
        [ACTION],
        [0],
        [NO_PROGRAM],
        [NO_PROGRAM],
        [NO_PROGRAM],
        [False],
        [True],
        [True],
        [True],
    )

    assert states == bytes([DENIED])
