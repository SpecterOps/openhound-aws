import pytest

from openhound_aws.statements import (
    ArnEqualsCondition,
    ArnLikeCondition,
    ArnNotEqualsCondition,
    ArnNotLikeCondition,
    BoolCondition,
    ConditionResult,
    EvaluationContext,
    NullCondition,
    Pattern,
    Statement,
    StringEqualsCondition,
    StringEqualsIgnoreCaseCondition,
    StringLikeCondition,
    StringNotEqualsCondition,
    StringNotEqualsIgnoreCaseCondition,
    StringNotLikeCondition,
)


PRINCIPAL_ARN = "arn:aws:iam::123456789012:user/alice"


@pytest.mark.parametrize(
    "condition_key",
    [
        "aws:PrincipalAccount",
        "aws:PrincipalArn",
        "aws:PrincipalOrgID",
        "aws:PrincipalOrgPaths",
        "aws:PrincipalType",
        "aws:ResourceAccount",
        "aws:ResourceOrgID",
        "aws:ResourceOrgPaths",
        "aws:userid",
        "aws:username",
    ],
)
def test_static_condition_keys_are_accepted(condition_key: str) -> None:
    pattern = Pattern.model_validate({"key": condition_key, "value": "expected"})

    assert pattern.key == condition_key


def test_evaluation_context_accepts_static_principal_and_resource_values() -> None:
    context = EvaluationContext(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        principal_org_id="o-example",
        principal_org_paths=["o-example/r-root/ou-workloads"],
        principal_type="User",
        user_id="AIDAEXAMPLE",
        username="alice",
        resource_account_id="123456789012",
        resource_org_id="o-example",
        resource_org_paths=["o-example/r-root/ou-resources"],
    )

    assert context.principal_org_paths == ["o-example/r-root/ou-workloads"]
    assert context.resource_org_paths == ["o-example/r-root/ou-resources"]
    assert context.values_for("aws:PrincipalAccount") == ["123456789012"]
    assert context.values_for("aws:PrincipalOrgPaths") == [
        "o-example/r-root/ou-workloads"
    ]


def test_static_tag_keys_and_exact_policy_variables_are_resolved() -> None:
    context = EvaluationContext(
        principal_tags={"team": ["platform"]},
        resource_tags={"team": ["engineering"]},
    )
    matching = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:PrincipalTag/Team": "platform"}
            },
        }
    )
    mismatching_variable = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {
                    "aws:PrincipalTag/Team": "${aws:ResourceTag/Team}"
                }
            },
        }
    )

    assert matching.evaluate_conditions(context) == ConditionResult.TRUE
    assert (
        mismatching_variable.evaluate_conditions(context)
        == ConditionResult.FALSE
    )


def test_policy_variables_resolve_embedded_defaults_and_multiple_values() -> None:
    context = EvaluationContext(
        principal_account_id="123456789012",
        username="alice",
        principal_tags={"team": ["engineering", "security"]},
        resource_tags={},
    )

    assert context.resolve_policy_values(
        [
            "home/${aws:username}-*",
            "${aws:PrincipalAccount}/${aws:PrincipalTag/Team}",
            "${aws:ResourceTag/Owner, 'guest'}",
        ]
    ) == [
        "home/alice-*",
        "123456789012/engineering",
        "123456789012/security",
        "guest",
    ]


def test_policy_variables_distinguish_absent_from_unavailable_context() -> None:
    known_absent = EvaluationContext(resource_tags={})
    unavailable = EvaluationContext(resource_tags=None)

    assert known_absent.resolve_policy_values(
        ["${aws:ResourceTag/Owner}"]
    ) == []
    assert unavailable.resolve_policy_values(
        ["${aws:ResourceTag/Owner}"]
    ) is None
    assert known_absent.resolve_policy_values(
        ["${aws:ResourceTag/Owner, 'guest'}"]
    ) == ["guest"]
    assert unavailable.resolve_policy_values(
        ["${aws:ResourceTag/Owner, 'guest'}"]
    ) == ["guest"]


def test_resource_and_not_resource_variables_use_request_context() -> None:
    context = EvaluationContext(username="alice")
    own_home = "arn:aws:s3:::example/home/alice/file.txt"
    other_home = "arn:aws:s3:::example/home/bob/file.txt"
    resource_statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/home/${aws:username}/*",
        }
    )
    not_resource_statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "NotResource": "arn:aws:s3:::example/home/${aws:username}/*",
        }
    )

    assert resource_statement.matches_resource(own_home, context)
    assert not resource_statement.matches_resource(other_home, context)
    assert not not_resource_statement.matches_resource(own_home, context)
    assert not_resource_statement.matches_resource(other_home, context)


def test_resource_selector_variables_preserve_unknown_and_known_precedence() -> None:
    target = "arn:aws:s3:::example/home/alice/file.txt"
    unavailable = EvaluationContext(username=None)
    resource_statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": [
                "arn:aws:s3:::example/home/${aws:username}/*",
                target,
            ],
        }
    )
    unknown_resource_statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/home/${aws:username}/*",
        }
    )
    unknown_not_resource_statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "NotResource": "arn:aws:s3:::example/home/${aws:username}/*",
        }
    )

    assert resource_statement.resource_match_details(target, unavailable)[0] == (
        ConditionResult.TRUE
    )
    assert unknown_resource_statement.resource_match_details(
        target,
        unavailable,
    )[0] == ConditionResult.UNKNOWN
    assert unknown_not_resource_statement.resource_match_details(
        target,
        unavailable,
    )[0] == ConditionResult.UNKNOWN
    assert not unknown_resource_statement.matches_resource(target, unavailable)
    assert not unknown_not_resource_statement.matches_resource(
        target,
        unavailable,
    )


def test_legacy_policy_version_leaves_resource_variables_literal() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/home/${aws:username}/*",
        }
    )

    assert not statement.matches_resource(
        "arn:aws:s3:::example/home/alice/file.txt",
        EvaluationContext(username="alice"),
        variables_enabled=False,
    )


def test_condition_policy_values_resolve_embedded_variables() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Condition": {
                "StringLike": {
                    "aws:PrincipalArn": (
                        "arn:aws:iam::123456789012:user/${aws:username}*"
                    )
                }
            },
        }
    )
    context = EvaluationContext(
        principal_arn=PRINCIPAL_ARN,
        username="alice",
    )

    assert statement.evaluate_conditions(context) == ConditionResult.TRUE


@pytest.mark.parametrize(
    ("condition_type", "actual", "expected", "matches"),
    [
        (StringEqualsCondition, "alice", ["alice", "bob"], True),
        (StringEqualsCondition, "carol", ["alice", "bob"], False),
        (StringNotEqualsCondition, "alice", ["alice", "bob"], False),
        (StringNotEqualsCondition, "carol", ["alice", "bob"], True),
        (StringEqualsIgnoreCaseCondition, "Alice", ["alice"], True),
        (StringNotEqualsIgnoreCaseCondition, "Alice", ["ALICE"], False),
        (StringLikeCondition, PRINCIPAL_ARN, ["arn:aws:iam::*:user/*"], True),
        (StringNotLikeCondition, PRINCIPAL_ARN, ["arn:aws:iam::*:role/*"], True),
        (ArnEqualsCondition, PRINCIPAL_ARN, [PRINCIPAL_ARN], True),
        (ArnNotEqualsCondition, PRINCIPAL_ARN, [PRINCIPAL_ARN], False),
        (ArnLikeCondition, PRINCIPAL_ARN, ["arn:aws:iam::*:user/*"], True),
        (ArnNotLikeCondition, PRINCIPAL_ARN, ["arn:aws:iam::*:role/*"], True),
        (BoolCondition, "TRUE", ["true"], True),
        (NullCondition, "present", ["false"], True),
        (NullCondition, "present", ["true"], False),
    ],
)
def test_condition_matches_values(
    condition_type: type,
    actual: str,
    expected: list[str],
    matches: bool,
) -> None:
    condition = condition_type(patterns={"aws:PrincipalArn": expected})

    assert condition.match_value(actual, expected) is matches


def test_statement_parses_discriminated_conditions_and_modifier() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "ec2:RunInstances",
            "Resource": "*",
            "Condition": {
                "ForAnyValue:StringEquals": {
                    "aws:PrincipalArn": [PRINCIPAL_ARN]
                },
                "ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/*"},
            },
        }
    )

    assert statement.conditions is not None
    assert isinstance(statement.conditions[0], StringEqualsCondition)
    assert statement.conditions[0].modifier == "ForAnyValue"
    assert statement.conditions[0].patterns[0].value == [PRINCIPAL_ARN]
    assert isinstance(statement.conditions[1], ArnLikeCondition)
    assert statement.conditions[1].modifier is None


def test_statement_matches_action_and_aws_principal_selectors() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sts:Assume*",
        }
    )

    assert statement.matches_action("sts:AssumeRole") is True
    assert statement.matches_principal(PRINCIPAL_ARN) is True
    assert (
        statement.matches_principal(
            "arn:aws:iam::210987654321:user/external"
        )
        is False
    )


def test_statement_not_principal_excludes_matching_principal() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Deny",
            "NotPrincipal": {"AWS": PRINCIPAL_ARN},
            "Action": "sts:AssumeRole",
        }
    )

    assert statement.matches_principal(PRINCIPAL_ARN) is False
    assert (
        statement.matches_principal(
            "arn:aws:iam::123456789012:user/bob"
        )
        is True
    )


def test_unknown_condition_key_and_operator_remain_unresolved() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Condition": {
                "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}
            },
        }
    )

    assert (
        statement.evaluate_conditions(EvaluationContext())
        == ConditionResult.UNKNOWN
    )


@pytest.mark.parametrize(
    ("modifier", "actual", "expected"),
    [
        ("ForAnyValue", ["engineering", "security"], ConditionResult.TRUE),
        ("ForAnyValue", ["finance", "legal"], ConditionResult.FALSE),
        ("ForAllValues", ["engineering", "security"], ConditionResult.TRUE),
        ("ForAllValues", ["engineering", "finance"], ConditionResult.FALSE),
    ],
)
def test_condition_applies_multivalue_modifier(
    modifier: str,
    actual: list[str],
    expected: ConditionResult,
) -> None:
    condition = StringLikeCondition(
        modifier=modifier,
        patterns={"aws:PrincipalOrgPaths": ["engineering", "security"]},
    )
    context = EvaluationContext(principal_org_paths=actual)

    assert condition.evaluate(context) == expected


def test_condition_returns_unknown_for_unavailable_static_context() -> None:
    condition = StringEqualsCondition(
        patterns={"aws:ResourceOrgID": "o-example"}
    )

    assert condition.evaluate(EvaluationContext()) == ConditionResult.UNKNOWN


def test_statement_conditions_use_and_semantics() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/*",
            "Condition": {
                "StringEquals": {
                    "aws:PrincipalAccount": "123456789012",
                    "aws:PrincipalOrgID": "o-example",
                },
                "ArnLike": {
                    "aws:PrincipalArn": "arn:aws:iam::123456789012:user/*"
                },
            },
        }
    )

    assert (
        statement.evaluate_conditions(
            EvaluationContext(
                principal_account_id="123456789012",
                principal_arn=PRINCIPAL_ARN,
                principal_org_id="o-example",
            )
        )
        == ConditionResult.TRUE
    )
    assert (
        statement.evaluate_conditions(
            EvaluationContext(
                principal_account_id="123456789012",
                principal_arn=PRINCIPAL_ARN,
                principal_org_id="o-other",
            )
        )
        == ConditionResult.FALSE
    )


def test_false_condition_dominates_unknown_condition() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/*",
            "Condition": {
                "StringEquals": {"aws:ResourceOrgID": "o-example"},
                "ArnEquals": {"aws:PrincipalArn": PRINCIPAL_ARN},
            },
        }
    )

    assert (
        statement.evaluate_conditions(
            EvaluationContext(principal_arn="arn:aws:iam::123456789012:user/bob")
        )
        == ConditionResult.FALSE
    )


@pytest.mark.parametrize(
    ("condition_type", "expected"),
    [
        (StringEqualsCondition, ConditionResult.FALSE),
        (StringNotEqualsCondition, ConditionResult.TRUE),
    ],
)
def test_known_absent_key_uses_operator_missing_key_semantics(
    condition_type: type,
    expected: ConditionResult,
) -> None:
    condition = condition_type(patterns={"aws:username": "alice"})
    context = EvaluationContext(known_absent={"aws:username"})

    assert condition.evaluate(context) == expected


def test_if_exists_parses_and_allows_known_absent_key() -> None:
    statement = Statement.model_validate(
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/*",
            "Condition": {
                "StringEqualsIfExists": {"aws:username": "alice"}
            },
        }
    )

    assert statement.conditions is not None
    assert isinstance(statement.conditions[0], StringEqualsCondition)
    assert statement.conditions[0].if_exists is True
    assert (
        statement.evaluate_conditions(
            EvaluationContext(known_absent={"aws:username"})
        )
        == ConditionResult.TRUE
    )
    assert (
        statement.evaluate_conditions(EvaluationContext())
        == ConditionResult.UNKNOWN
    )


@pytest.mark.parametrize(
    ("modifier", "expected"),
    [
        ("ForAllValues", ConditionResult.TRUE),
        ("ForAnyValue", ConditionResult.FALSE),
    ],
)
def test_empty_multivalue_context_uses_modifier_semantics(
    modifier: str,
    expected: ConditionResult,
) -> None:
    condition = StringEqualsCondition(
        modifier=modifier,
        patterns={"aws:PrincipalOrgPaths": "o-example/*"},
    )
    context = EvaluationContext(known_absent={"aws:PrincipalOrgPaths"})

    assert condition.evaluate(context) == expected


@pytest.mark.parametrize(
    ("known_absent", "expected_value", "expected_result"),
    [
        (False, "false", ConditionResult.TRUE),
        (False, "true", ConditionResult.FALSE),
        (True, "false", ConditionResult.FALSE),
        (True, "true", ConditionResult.TRUE),
    ],
)
def test_null_condition_matches_key_presence(
    known_absent: bool,
    expected_value: str,
    expected_result: ConditionResult,
) -> None:
    condition = NullCondition(patterns={"aws:username": expected_value})
    context = EvaluationContext(
        username=None if known_absent else "alice",
        known_absent={"aws:username"} if known_absent else set(),
    )

    assert condition.evaluate(context) == expected_result
