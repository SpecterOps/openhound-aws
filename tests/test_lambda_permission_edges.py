import json

from openhound_aws.kinds import edges as ek
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.permissions import base as permission_base
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.lambda_permissions import LambdaPermissions
from openhound_aws.permissions.targets import PERMISSION_TARGETS_BY_RESOURCE_TYPE
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)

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
    lookup = function._lookup
    evaluator = LambdaPermissions(
        FUNCTION_ARN,
        ACCOUNT_ID,
        "lambda:function",
        lookup,
        permission_rows=lookup.permissions,
        statement_rows=lookup.statements,
    )
    return [
        permission_edge(candidate)
        for candidate in evaluator.permission_candidates
    ]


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
        statement_rows=(statement,),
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
        PERMISSION_TARGETS_BY_RESOURCE_TYPE[
            LambdaFunction.resource_type
        ].permission_edges((_finalized_row(permission),))
    )
    assert [edge.kind for edge in edges] == [
        ek.CAN_UPDATE_LAMBDA_CODE
    ]
    assert lookup.permission_requests == 0
    assert lookup.resource_policy_requests == 0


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
        PERMISSION_TARGETS_BY_RESOURCE_TYPE[
            LambdaFunction.resource_type
        ].permission_edges(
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
