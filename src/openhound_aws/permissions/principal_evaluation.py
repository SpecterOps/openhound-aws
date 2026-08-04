from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.pass_role import PASS_ROLE_EVALUATION_ACTIONS
from openhound_aws.permissions.principal_compositions import (
    PRINCIPAL_COMPOSITION_ACTIONS,
)


ROLE_SELF_PERMISSION_ACTIONS = frozenset({"sts:GetSessionToken"})
USER_SELF_PERMISSION_ACTIONS = frozenset(
    {"sts:GetFederationToken", "sts:GetSessionToken"}
)

PRINCIPAL_EVALUATION_ACTIONS = (
    PRINCIPAL_COMPOSITION_ACTIONS
    | EKS_COMPOSITION_ACTIONS
    | PASS_ROLE_EVALUATION_ACTIONS
    | ROLE_SELF_PERMISSION_ACTIONS
    | USER_SELF_PERMISSION_ACTIONS
)

_CATALOG_ACTIONS = frozenset(definition.action for definition in PERMISSION_DEFINITIONS)
if _unknown_actions := PRINCIPAL_EVALUATION_ACTIONS - _CATALOG_ACTIONS:
    raise ValueError(
        "Principal evaluation actions are missing from the permission catalog: "
        f"{', '.join(sorted(_unknown_actions))}"
    )
