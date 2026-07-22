from openhound_aws.kinds import edges as ek

from .types import ActionTargetDefinition, PermissionDefinition

LAMBDA_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "lambda:AddPermission",
        ek.CAN_ADD_LAMBDA_PERMISSION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:CreateEventSourceMapping",
        ek.CAN_CREATE_LAMBDA_EVENT_SOURCE,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:CreateFunction",
        ek.CAN_CREATE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="function:*",
            region_scope="regional",
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "lambda:DeleteFunction",
        ek.CAN_DELETE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:InvokeFunction",
        ek.CAN_INVOKE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:RemovePermission",
        ek.CAN_REMOVE_LAMBDA_PERMISSION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionCode",
        ek.CAN_UPDATE_LAMBDA_CODE,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionConfiguration",
        ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionUrlConfig",
        ek.CAN_UPDATE_LAMBDA_URL_CONFIG,
        frozenset({"lambda:function"}),
    ),
)
