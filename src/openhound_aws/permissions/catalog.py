from openhound_aws.permissions.definitions import (
    ActionTargetDefinition,
    PermissionDefinition,
    PermissionProjection,
    ResourcePolicyMode,
)
from openhound_aws.permissions.definitions.cloudformation import (
    CLOUDFORMATION_PERMISSION_DEFINITIONS,
)
from openhound_aws.permissions.definitions.ec2 import EC2_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.eks import EKS_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.iam import IAM_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.kms import KMS_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.lambda_ import LAMBDA_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.s3 import S3_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.ssm import SSM_PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions.sts import STS_PERMISSION_DEFINITIONS

__all__ = [
    "ACTION_TO_EDGE_KIND",
    "ACTION_TO_DERIVED_EDGE_KINDS",
    "ACTION_TO_PROJECTION",
    "PERMISSION_DEFINITIONS",
    "ActionTargetDefinition",
    "PermissionDefinition",
    "PermissionProjection",
    "ResourcePolicyMode",
    "action_target_rule_rows",
    "actions_for_resource_type",
]


PERMISSION_DEFINITIONS = (
    *CLOUDFORMATION_PERMISSION_DEFINITIONS,
    *EC2_PERMISSION_DEFINITIONS,
    *EKS_PERMISSION_DEFINITIONS,
    *IAM_PERMISSION_DEFINITIONS,
    *KMS_PERMISSION_DEFINITIONS,
    *LAMBDA_PERMISSION_DEFINITIONS,
    *S3_PERMISSION_DEFINITIONS,
    *SSM_PERMISSION_DEFINITIONS,
    *STS_PERMISSION_DEFINITIONS,
)


if len({definition.action for definition in PERMISSION_DEFINITIONS}) != len(
    PERMISSION_DEFINITIONS
):
    raise ValueError("Permission definitions must contain unique actions")


ACTION_TO_EDGE_KIND = {
    definition.action: definition.edge_kind
    for definition in PERMISSION_DEFINITIONS
    if definition.edge_kind is not None
}

ACTION_TO_DERIVED_EDGE_KINDS = {
    definition.action: definition.derived_edge_kinds
    for definition in PERMISSION_DEFINITIONS
    if definition.derived_edge_kinds
}

ACTION_TO_PROJECTION = {
    definition.action: definition.projection
    for definition in PERMISSION_DEFINITIONS
}


def actions_for_resource_type(resource_type: str) -> frozenset[str]:
    return frozenset(
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if resource_type in definition.resource_types
        and definition.edge_kind is not None
    )


def action_target_rule_rows() -> tuple[tuple[object, ...], ...]:
    """Return SQL rows for actions with exceptional evaluation targets."""
    rows: list[tuple[object, ...]] = []
    for definition in PERMISSION_DEFINITIONS:
        target = definition.target
        if target is None:
            continue
        if len(definition.resource_types) != 1:
            raise ValueError(
                f"Targeted action {definition.action} must have one resource type"
            )

        rows.append(
            (
                definition.action,
                target.mode,
                definition.action.partition(":")[0],
                target.resource_path,
                next(iter(definition.resource_types)),
                target.action_scope,
                target.region_scope,
                target.preserve_evaluation_target,
                target.account_local,
                target.parent_resource_type,
                target.resource_suffix,
            )
        )
    return tuple(rows)
