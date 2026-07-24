from openhound_aws.permissions.definitions import (
    ActionTargetDefinition,
    PermissionDefinition,
    PermissionEvaluationOwner,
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
    "ACTION_TO_EVALUATION_OWNER",
    "ActionTargetDefinition",
    "PERMISSION_DEFINITIONS",
    "PermissionDefinition",
    "PermissionEvaluationOwner",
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

ACTION_TO_EVALUATION_OWNER = {
    definition.action: definition.evaluation_owner
    for definition in PERMISSION_DEFINITIONS
}


def actions_for_resource_type(resource_type: str) -> frozenset[str]:
    return frozenset(
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if resource_type in definition.resource_types
        and definition.edge_kind is not None
    )
