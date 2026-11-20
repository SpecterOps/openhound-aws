import json

from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.statements import EvaluationContext


def _evidence(value: str) -> ConditionEvidence:
    return ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id=value,
        condition={"StringEquals": {"iam:PassedToService": value}},
    )


def test_empty_condition_evidence_is_unconditional() -> None:
    evidence = ConditionEvidence()

    assert not evidence
    assert evidence.allows(EvaluationContext())
    assert evidence.to_json() == ""


def test_required_evidence_requires_every_condition_path() -> None:
    evidence = _evidence("ec2.amazonaws.com").require(_evidence("lambda.amazonaws.com"))

    assert not evidence.allows(EvaluationContext(passed_to_service="ec2.amazonaws.com"))


def test_alternative_evidence_accepts_any_condition_path() -> None:
    evidence = _evidence("ec2.amazonaws.com").alternative(
        _evidence("lambda.amazonaws.com")
    )

    assert evidence.allows(EvaluationContext(passed_to_service="ec2.amazonaws.com"))
    assert evidence.allows(EvaluationContext(passed_to_service="lambda.amazonaws.com"))


def test_unconditional_alternative_makes_evidence_unconditional() -> None:
    assert not _evidence("ec2.amazonaws.com").alternative(ConditionEvidence())


def test_deny_evidence_allows_only_when_the_deny_condition_is_not_true() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="resource",
        evaluation_scope="arn:aws:s3:::example",
        statement_id="deny:0",
        condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
        effect="Deny",
    )

    assert not evidence.allows(
        EvaluationContext(passed_to_service="lambda.amazonaws.com")
    )
    assert evidence.allows(EvaluationContext(passed_to_service="ec2.amazonaws.com"))


def test_duckdb_shape_round_trips_through_typed_evidence() -> None:
    evidence = ConditionEvidence.from_json(
        json.dumps(
            [
                {
                    "evaluation_type": "scp",
                    "evaluation_scope": "r-root",
                    "alternatives": [
                        {
                            "statement_id": "scp:0",
                            "condition": None,
                            "resolution": "unknown",
                            "defaulted": True,
                        }
                    ],
                }
            ]
        )
    )

    assert evidence
    assert ConditionEvidence.from_json(evidence.to_json()) == evidence


def test_resolve_drops_satisfied_condition_evidence() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
    )

    assert not evidence.resolve(EvaluationContext(resource_tags={"owner": ["alice"]}))


def test_resolve_rejects_known_false_condition_evidence() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
    )

    assert evidence.resolve(EvaluationContext(resource_tags={})) is None


def test_resolve_preserves_unavailable_condition_evidence() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
    )

    assert evidence.resolve(EvaluationContext()) == evidence


def test_resolve_rejects_matching_deny_condition_evidence() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="resource",
        evaluation_scope="arn:aws:s3:::example",
        statement_id="deny:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
        effect="Deny",
    )

    assert (
        evidence.resolve(EvaluationContext(resource_tags={"owner": ["alice"]})) is None
    )


def test_resolve_drops_known_non_matching_deny_condition_evidence() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="resource",
        evaluation_scope="arn:aws:s3:::example",
        statement_id="deny:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
        effect="Deny",
    )

    assert not evidence.resolve(EvaluationContext(resource_tags={}))


def test_deferred_resource_selector_is_resolved_against_concrete_target() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:variable-resource",
        condition=None,
        resource="arn:aws:iam::123456789012:role/${aws:username}",
        policy_version="2012-10-17",
    )
    context = EvaluationContext(username="alice")

    assert evidence.has_resource_selectors
    assert not evidence.resolve(
        context,
        "arn:aws:iam::123456789012:role/alice",
    )
    assert (
        evidence.resolve(
            context,
            "arn:aws:iam::123456789012:role/bob",
        )
        is None
    )


def test_deferred_not_resource_deny_allows_only_excluded_target() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity_deny",
        evaluation_scope="deny:variable-not-resource",
        statement_id="deny:variable-not-resource",
        condition=None,
        not_resource="arn:aws:s3:::example/${aws:username}/*",
        policy_version="2012-10-17",
        effect="Deny",
    )
    context = EvaluationContext(username="alice")

    assert not evidence.resolve(
        context,
        "arn:aws:s3:::example/alice/file.txt",
    )
    assert (
        evidence.resolve(
            context,
            "arn:aws:s3:::example/bob/file.txt",
        )
        is None
    )


def test_deferred_selector_uses_pre_normalization_resource_arn() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:account-target",
        condition=None,
        resource="arn:aws:iam::123456789012:role/${aws:username}",
        evaluation_resource_arn="arn:aws:iam::123456789012:role/alice",
        policy_version="2012-10-17",
    )

    assert not evidence.resolve(
        EvaluationContext(username="alice"),
        "arn:aws:iam::123456789012:root",
    )


def test_evidence_combiners_remove_exact_duplicate_inputs() -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:duplicate",
        condition={"StringEquals": {"aws:username": "alice"}},
    )

    required = require_condition_evidence((evidence, evidence))
    alternatives = alternative_condition_evidence((evidence, evidence))

    assert len(required.any_of) == 1
    assert len(required.any_of[0].all_of) == 1
    assert len(alternatives.any_of) == 1


def test_large_required_alternatives_preserve_both_policy_layers_compactly() -> None:
    from openhound_aws.permissions.evidence import ConditionEvidence
    from openhound_aws.statements import EvaluationContext

    def layer(name):
        return ConditionEvidence(
            any_of=tuple(
                ConditionEvidence.from_scope(
                    evaluation_type=name,
                    evaluation_scope=name,
                    statement_id=f"{name}{i}",
                    condition={"StringEquals": {f"aws:PrincipalTag/{name}": str(i)}},
                ).any_of[0]
                for i in range(80)
            )
        )

    combined = layer("left").require(layer("right"))
    assert len(combined.any_of) == 1
    assert len(combined.any_of[0].all_of) == 2
    for left, right, expected in [
        ("0", "79", True),
        ("absent", "0", False),
        ("0", "absent", False),
    ]:
        assert (
            combined.allows(
                EvaluationContext(principal_tags={"left": [left], "right": [right]})
            )
            is expected
        )


def test_large_required_evidence_factors_intermediate_products_without_inventing_correlations() -> (
    None
):
    from openhound_aws.permissions.evidence import ConditionEvidence, ConditionPath
    from openhound_aws.statements import EvaluationContext

    def option(name, value):
        return ConditionEvidence.from_scope(
            evaluation_type=name,
            evaluation_scope=name,
            statement_id=f"{name}{value}",
            condition={"StringEquals": {f"aws:PrincipalTag/{name}": str(value)}},
        )

    left = ConditionEvidence(
        any_of=tuple(option("left", i).any_of[0] for i in range(20))
    )
    right = ConditionEvidence(
        any_of=tuple(option("right", i).any_of[0] for i in range(20))
    )
    third = ConditionEvidence(
        any_of=tuple(option("third", i).any_of[0] for i in range(80))
    )
    complete = left.require(right).require(third)
    assert len(complete.any_of) == 1
    assert len(complete.any_of[0].all_of) == 3
    correlated = ConditionEvidence(
        any_of=tuple(
            ConditionPath(
                all_of=option("left", i).any_of[0].all_of
                + option("right", i).any_of[0].all_of
            )
            for i in range(20)
        )
    )
    combined = correlated.require(third)
    for left_value, right_value, expected in [("0", "0", True), ("0", "1", False)]:
        context = EvaluationContext(
            principal_tags={
                "left": [left_value],
                "right": [right_value],
                "third": ["0"],
            }
        )
        assert combined.allows(context) is expected
    # Different mechanisms keep their different required layers.
    alternative = complete.alternative(option("grant", 0))
    assert len(alternative.any_of) == 2


def test_malformed_evidence_json_uses_existing_empty_fallback() -> None:
    assert ConditionEvidence.from_json('{"any_of":') is ConditionEvidence.empty()
