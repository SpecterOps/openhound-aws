import json

from openhound_aws.kinds import edges as ek
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.permissions import base as permission_base
from openhound_aws.permissions.lambda_permissions import (
    LAMBDA_PERMISSION_ACTIONS,
    LambdaPermissions,
)
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.permissions.evidence import ConditionEvidence

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
FUNCTION_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:example"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/caller"
OTHER_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"


class LambdaPermissionLookup:
    def __init__(
        self,
        permissions: tuple[ProvisionalPermission, ...] = (),
        statements: tuple[ResourcePolicyStatementRow, ...] = (),
        constraints: tuple[ConstraintPolicyStatementRow, ...] = (),
        boundary_principals: frozenset[str] = frozenset(),
    ) -> None:
        self.permissions = permissions
        self.statements = statements
        self.constraints = constraints
        self.boundary_principals = boundary_principals
        self.permission_requests = 0
        self.resource_policy_requests = 0

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        self.permission_requests += 1
        return self.permissions

    def resource_model_permissions_for_resource(
        self,
        resource_arn: str,
        additional_actions: frozenset[str] = frozenset(),
    ) -> tuple[ProvisionalPermission, ...]:
        self.permission_requests += 1
        return tuple(
            permission
            for permission in self.permissions
            if permission.action in LAMBDA_PERMISSION_ACTIONS | additional_actions
        )

    def resource_policy_statements(
        self, resource_arn: str
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        self.resource_policy_requests += 1
        return self.statements

    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[str, str, str, str] | None:
        if principal_arn == USER_ARN:
            return ACCOUNT_ID, "User", "alice", "AIDAALICE"
        if principal_arn == ROLE_ARN:
            return ACCOUNT_ID, "Role", "caller", "AROACALLER"
        if principal_arn == OTHER_USER_ARN:
            return OTHER_ACCOUNT_ID, "User", "bob", "AIDABOB"
        return None

    def account_organization(self, account_id: str) -> tuple[str, str, str] | None:
        return None

    def permission_boundary(self, principal_arn: str) -> str | None:
        if principal_arn in self.boundary_principals:
            return f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"
        return None

    def principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return self.constraints

    def organization_constraint_statements(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return ()

    def organization_policy_scopes(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[str, ...]:
        return ()

    def iam_principals(self) -> tuple[tuple[str, str, str], ...]:
        return (
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
            (OTHER_USER_ARN, OTHER_ACCOUNT_ID, "IAMUser"),
        )


def _function() -> LambdaFunction:
    return LambdaFunction.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Function": {
                "FunctionName": "example",
                "FunctionArn": FUNCTION_ARN,
            },
        }
    )


def _permission(
    action: str,
    principal_arn: str = USER_ARN,
    principal_account_id: str = ACCOUNT_ID,
    conditions: str = "",
) -> ProvisionalPermission:
    return ProvisionalPermission(
        principal_arn=principal_arn,
        principal_account_id=principal_account_id,
        action=action,
        resource_arn=FUNCTION_ARN,
        resource_account_id=ACCOUNT_ID,
        resource_type="lambda:function",
        resource_has_policy=True,
        condition_evidence=ConditionEvidence.from_json(conditions),
    )


def _policy_row(statement: dict, index: int = 0) -> ResourcePolicyStatementRow:
    condition = statement.get("Condition")
    return ResourcePolicyStatementRow(
        statement_id=f"lambda:{index}",
        policy_eval_type="resource",
        policy_resource_arn=FUNCTION_ARN,
        resource_type="lambda:function",
        resource_account_id=ACCOUNT_ID,
        statement_json=json.dumps(statement),
        effect=statement["Effect"],
        principal_json=json.dumps(statement.get("Principal")),
        condition=json.dumps(condition) if condition is not None else None,
        has_action="Action" in statement,
        has_not_action="NotAction" in statement,
        has_resource="Resource" in statement,
        has_not_resource="NotResource" in statement,
    )


def _constraint_row(
    statement: dict,
    evaluation_type: str = "permissions_boundary",
) -> ConstraintPolicyStatementRow:
    condition = statement.get("Condition")
    return ConstraintPolicyStatementRow(
        statement_id="constraint:0",
        evaluation_type=evaluation_type,
        evaluation_scope="boundary",
        policy_identifier="boundary",
        statement_json=json.dumps(statement),
        condition=json.dumps(condition) if condition is not None else None,
    )


def _permission_edges(function: LambdaFunction) -> list:
    return [edge for edge in function.edges if edge.kind != ek.CONTAINS]


def _finalized_row(permission: ProvisionalPermission) -> tuple:
    return (
        permission.principal_arn,
        permission.principal_account_id,
        permission.action,
        permission.resource_arn,
        permission.resource_account_id,
        permission.resource_type,
        permission.resource_has_policy,
        permission.condition_evidence.to_json(),
    )


def test_resource_policy_statements_are_parsed_once_per_evaluator(
    monkeypatch,
) -> None:
    statement = _policy_row(
        {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": FUNCTION_ARN,
        }
    )
    lookup = LambdaPermissionLookup(statements=(statement,))
    evaluator = LambdaPermissions(
        FUNCTION_ARN,
        ACCOUNT_ID,
        "lambda:function",
        lookup,
    )
    request = evaluator._request(
        USER_ARN,
        ACCOUNT_ID,
        "lambda:InvokeFunction",
    )
    original_parse_statement = permission_base.parse_statement
    parse_calls = 0

    def tracked_parse_statement(statement_json: str):
        nonlocal parse_calls
        parse_calls += 1
        return original_parse_statement(statement_json)

    monkeypatch.setattr(
        permission_base,
        "parse_statement",
        tracked_parse_statement,
    )

    assert evaluator.evaluate_resource_policy(
        request,
        require_allow=True,
    ).allowed
    assert evaluator.evaluate_resource_policy(
        request,
        require_allow=True,
    ).allowed
    assert parse_calls == 1


def test_lambda_management_permission_is_emitted_by_principal_dispatch() -> None:
    permission = _permission("lambda:UpdateFunctionCode")
    function = _function()
    lookup = LambdaPermissionLookup(permissions=(permission,))
    function._lookup = lookup

    assert _permission_edges(function) == []
    edges = list(
        LambdaFunction.identity_final_permission_edges(
            (_finalized_row(permission),)
        )
    )
    assert [edge.kind for edge in edges] == [
        ek.CAN_UPDATE_LAMBDA_CODE
    ]
    assert lookup.permission_requests == 1
    assert lookup.resource_policy_requests == 1


def test_cross_account_lambda_management_permission_is_rejected() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(
            _permission(
                "lambda:UpdateFunctionCode",
                principal_arn=OTHER_USER_ARN,
                principal_account_id=OTHER_ACCOUNT_ID,
            ),
        )
    )

    assert _permission_edges(function) == []


def test_lambda_management_and_invoke_paths_form_meta_edge_once() -> None:
    permissions = (
        _permission("lambda:UpdateFunctionCode"),
        _permission("lambda:UpdateFunctionConfiguration"),
        _permission("lambda:InvokeFunction"),
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(permissions=permissions)

    resource_edges = _permission_edges(function)
    management_edges = list(
        LambdaFunction.identity_final_permission_edges(
            tuple(_finalized_row(permission) for permission in permissions[:2])
        )
    )
    all_edges = management_edges + resource_edges

    assert [edge.kind for edge in management_edges] == [
        ek.CAN_UPDATE_LAMBDA_CODE,
        ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
    ]
    assert {edge.kind for edge in resource_edges} == {
        ek.CAN_INVOKE_LAMBDA_FUNCTION,
        ek.LAMBDA_FUNCTION_WRITE,
    }
    assert len(
        {
            (edge.start.value, edge.end.value, edge.kind)
            for edge in all_edges
        }
    ) == len(all_edges)


def test_same_account_identity_invoke_does_not_require_policy_allow() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(_permission("lambda:InvokeFunction"),)
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_lambda_policy_deny_blocks_same_account_identity_invoke() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(_permission("lambda:InvokeFunction"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
    )

    assert _permission_edges(function) == []


def test_cross_account_lambda_invoke_requires_policy_allow() -> None:
    permission = _permission(
        "lambda:InvokeFunction",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(permissions=(permission,))
    assert _permission_edges(function) == []

    function._lookup = LambdaPermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": OTHER_USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_cross_account_lambda_invoke_accepts_account_delegation() -> None:
    permission = _permission(
        "lambda:InvokeFunction",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"
                    },
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_direct_user_invoke_bypasses_boundary_implicit_deny() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                }
            ),
        ),
        boundary_principals=frozenset({USER_ARN}),
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_account_transport_owns_sql_final_direct_lambda_grants() -> None:
    class AccountTransportLookup(LambdaPermissionLookup):
        def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            return ()

    function = _function()
    function._lookup = AccountTransportLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        )
    )

    assert _permission_edges(function) == []


def test_direct_user_invoke_honors_identity_and_boundary_explicit_denies() -> None:
    policy = _policy_row(
        {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": FUNCTION_ARN,
        }
    )
    denies = (
        _constraint_row(
            {
                "Effect": "Deny",
                "Action": "lambda:InvokeFunction",
                "Resource": FUNCTION_ARN,
            },
            evaluation_type="identity",
        ),
        _constraint_row(
            {
                "Effect": "Deny",
                "Action": "lambda:InvokeFunction",
                "Resource": FUNCTION_ARN,
            }
        ),
    )

    for deny in denies:
        function = _function()
        function._lookup = LambdaPermissionLookup(
            statements=(policy,),
            constraints=(deny,),
            boundary_principals=frozenset({USER_ARN}),
        )

        assert _permission_edges(function) == []


def test_direct_role_invoke_requires_boundary_allow() -> None:
    policy = _policy_row(
        {
            "Effect": "Allow",
            "Principal": {"AWS": ROLE_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": FUNCTION_ARN,
        }
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(policy,),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                }
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )
    assert _permission_edges(function) == []

    function._lookup = LambdaPermissionLookup(
        statements=(policy,),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_lambda_account_principal_is_not_expanded_as_direct_grant() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
    )

    assert _permission_edges(function) == []


def test_lambda_wildcard_grant_expands_only_same_account_principals() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                }
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )

    edges = _permission_edges(function)

    assert {edge.start.value for edge in edges} == {USER_ARN, ROLE_ARN}
    assert {edge.kind for edge in edges} == {ek.CAN_INVOKE_LAMBDA_FUNCTION}


def test_lambda_wildcard_grant_evaluates_principal_condition() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                    "Condition": {"StringNotEquals": {"aws:username": "alice"}},
                }
            ),
        )
    )

    edges = _permission_edges(function)

    assert [edge.start.value for edge in edges] == [ROLE_ARN]


def test_lambda_preserves_unresolved_policy_condition() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                }
            ),
        ),
    )

    edges = _permission_edges(function)

    assert [edge.kind for edge in edges] == [ek.CAN_INVOKE_LAMBDA_FUNCTION]
    assert edges[0].properties.has_conditions is True
    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    alternative = evidence.any_of[0].all_of[0].alternatives[0]
    assert evidence.any_of[0].all_of[0].evaluation_type == "resource"
    assert alternative.resolution == "unknown"


def test_lambda_preserves_unresolved_policy_allows_as_alternatives() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        statements=tuple(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                    "Condition": {"IpAddress": {"aws:SourceIp": source_ip}},
                },
                index,
            )
            for index, source_ip in enumerate(("192.0.2.0/24", "198.51.100.0/24"))
        ),
    )

    edges = _permission_edges(function)

    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    assert len(evidence.any_of) == 2
    assert {
        path.all_of[0].alternatives[0].statement_id for path in evidence.any_of
    } == {"lambda:0", "lambda:1"}


def test_same_account_identity_ignores_unneeded_conditional_allow() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(_permission("lambda:InvokeFunction"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                }
            ),
        ),
    )

    edges = _permission_edges(function)

    assert [edge.kind for edge in edges] == [ek.CAN_INVOKE_LAMBDA_FUNCTION]
    assert edges[0].properties.has_conditions is False


def test_direct_invoke_grant_remains_an_independent_identity_alternative() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(
            _permission(
                "lambda:InvokeFunction",
                conditions='[{"statement_id":"conditional-identity"}]',
            ),
        ),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "lambda:InvokeFunction",
                    "Resource": FUNCTION_ARN,
                }
            ),
        ),
    )

    edges = _permission_edges(function)

    assert [edge.kind for edge in edges] == [ek.CAN_INVOKE_LAMBDA_FUNCTION]
    assert edges[0].properties.has_conditions is False
