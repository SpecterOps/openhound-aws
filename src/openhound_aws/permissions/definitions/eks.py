from .types import PermissionDefinition, PermissionEvaluationOwner


EKS_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "eks:AssociateAccessPolicy",
        None,
        frozenset({"eks:access-entry"}),
        PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
    PermissionDefinition(
        "eks:CreateAccessEntry",
        None,
        frozenset({"eks:cluster"}),
        PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
    PermissionDefinition(
        "eks:CreateNodegroup",
        None,
        frozenset({"eks:cluster"}),
        PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
    PermissionDefinition(
        "eks:CreatePodIdentityAssociation",
        None,
        frozenset({"eks:cluster"}),
        PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
)
