from dlt.common import json

from openhound_aws.kinds import edges as ek
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.lambda_permissions import LambdaPermissionProjector
from openhound_aws.permissions.types import EvaluatedPermission

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
FUNCTION_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:example"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
OTHER_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"


class LambdaPermissionLookup:
    def __init__(
        self,
        permissions: tuple[EvaluatedPermission, ...] = (),
    ) -> None:
        self.permissions = permissions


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
) -> EvaluatedPermission:
    return EvaluatedPermission(
        principal_arn=principal_arn,
        principal_account_id=principal_account_id,
        action=action,
        resource_arn=FUNCTION_ARN,
        resource_account_id=ACCOUNT_ID,
        resource_type="lambda:function",
        condition_evidence=ConditionEvidence.from_json(conditions),
    )


def _permission_edges(function: LambdaFunction) -> list:
    lookup = function._lookup
    evaluator = LambdaPermissionProjector(lookup.permissions)
    return [
        permission_edge(candidate)
        for candidate in evaluator.permission_candidates
    ]


def test_lambda_management_permission_is_emitted_by_lambda_projector() -> None:
    permission = _permission("lambda:UpdateFunctionCode")
    function = _function()
    lookup = LambdaPermissionLookup(permissions=(permission,))
    function._lookup = lookup

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_UPDATE_LAMBDA_CODE
    ]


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


def test_lambda_management_and_invoke_paths_are_replaced_by_meta_edge() -> None:
    permissions = (
        _permission("lambda:UpdateFunctionCode"),
        _permission("lambda:UpdateFunctionConfiguration"),
        _permission("lambda:InvokeFunction"),
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(permissions=permissions)

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.LAMBDA_FUNCTION_WRITE
    ]
    components = json.loads(
        _permission_edges(function)[0].properties.composite_components
    )
    assert {component["kind"] for component in components} == {
        ek.CAN_UPDATE_LAMBDA_CODE,
        ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
        ek.CAN_INVOKE_LAMBDA_FUNCTION,
    }
    assert all(component["target_arn"] == FUNCTION_ARN for component in components)


def test_native_finalized_same_account_invoke_is_projected() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(_permission("lambda:InvokeFunction"),)
    )

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_native_finalized_cross_account_invoke_is_projected() -> None:
    permission = _permission(
        "lambda:InvokeFunction",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    function = _function()
    function._lookup = LambdaPermissionLookup(permissions=(permission,))

    assert [edge.kind for edge in _permission_edges(function)] == [
        ek.CAN_INVOKE_LAMBDA_FUNCTION
    ]


def test_native_finalized_invoke_preserves_condition_evidence() -> None:
    function = _function()
    function._lookup = LambdaPermissionLookup(
        permissions=(_permission(
            "lambda:InvokeFunction",
            conditions=ConditionEvidence.from_scope(
                evaluation_type="resource",
                evaluation_scope=FUNCTION_ARN,
                statement_id="lambda:allow",
                condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            ).to_json(),
        ),),
    )

    edges = _permission_edges(function)

    assert [edge.kind for edge in edges] == [ek.CAN_INVOKE_LAMBDA_FUNCTION]
    assert edges[0].properties.has_conditions is True
