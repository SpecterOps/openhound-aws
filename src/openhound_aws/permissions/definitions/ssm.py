from openhound_aws.kinds import edges as ek

from .types import PermissionDefinition, PermissionProjection

SSM_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "ssm:CreateAssociation",
        ek.CAN_CREATE_SSM_ASSOCIATION,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ssm:CreateDocument", ek.CAN_CREATE_SSM_DOCUMENT, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "ssm:DeleteParameter", ek.CAN_DELETE_PARAMETER, frozenset({"ssm:parameter"})
    ),
    PermissionDefinition(
        "ssm:GetParameter",
        ek.CAN_GET_SSM_PARAMETER,
        frozenset({"ssm:parameter"}),
        projection=PermissionProjection.SSM,
    ),
    PermissionDefinition(
        "ssm:PutParameter",
        ek.CAN_PUT_PARAMETER,
        frozenset({"ssm:parameter"}),
        projection=PermissionProjection.SSM,
    ),
    PermissionDefinition(
        "ssm:SendCommand",
        ek.SSM_CAN_SEND_COMMAND,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
    PermissionDefinition(
        "ssm:StartAutomationExecution",
        ek.CAN_START_SSM_AUTOMATION_EXECUTION,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ssm:StartSession",
        ek.SSM_CAN_START_SESSION,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
)
