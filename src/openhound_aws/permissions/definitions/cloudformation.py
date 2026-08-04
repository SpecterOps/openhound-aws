from openhound_aws.kinds import edges as ek

from .types import PermissionDefinition, PermissionEvaluationOwner


CLOUDFORMATION_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "cloudformation:CreateChangeSet",
        ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET,
        frozenset({"cloudformation:stack"}),
    ),
    PermissionDefinition(
        "cloudformation:CreateStack",
        ek.CAN_CREATE_CLOUD_FORMATION_STACK,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "cloudformation:CreateStackInstances",
        None,
        frozenset({"aws:account"}),
        evaluation_owner=PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
    PermissionDefinition(
        "cloudformation:CreateStackSet",
        ek.CAN_CREATE_CLOUD_FORMATION_STACK_SET,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "cloudformation:ExecuteChangeSet",
        ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET,
        frozenset({"cloudformation:stack"}),
    ),
    PermissionDefinition(
        "cloudformation:UpdateStack",
        ek.CAN_UPDATE_CLOUD_FORMATION_STACK,
        frozenset({"cloudformation:stack"}),
    ),
    PermissionDefinition(
        "cloudformation:UpdateStackSet",
        ek.CAN_UPDATE_CLOUD_FORMATION_STACK_SET,
        frozenset({"cloudformation:stackset"}),
    ),
)
