from .types import PermissionDefinition, PermissionProjection

EKS_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "eks:AssociateAccessPolicy",
        None,
        frozenset({"eks:access-entry"}),
        PermissionProjection.PRINCIPAL,
    ),
    PermissionDefinition(
        "eks:CreateAccessEntry",
        None,
        frozenset({"eks:cluster"}),
        PermissionProjection.PRINCIPAL,
    ),
    PermissionDefinition(
        "eks:CreateNodegroup",
        None,
        frozenset({"eks:cluster"}),
        PermissionProjection.PRINCIPAL,
    ),
    PermissionDefinition(
        "eks:CreatePodIdentityAssociation",
        None,
        frozenset({"eks:cluster"}),
        PermissionProjection.PRINCIPAL,
    ),
)
