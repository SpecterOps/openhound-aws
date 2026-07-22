from openhound_aws.kinds import edges as ek

from .types import PermissionDefinition


EKS_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "eks:CreateNodegroup", ek.CAN_CREATE_EKS_NODEGROUP, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "eks:CreatePodIdentityAssociation",
        ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
        frozenset({"eks:cluster"}),
    ),
)
