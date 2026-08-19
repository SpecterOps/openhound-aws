from openhound_aws.kinds import edges as ek

from .types import (
    ActionTargetDefinition,
    PermissionDefinition,
    PermissionProjection,
    ResourcePolicyMode,
)

STS_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "sts:AssumeRole",
        ek.CAN_ASSUME_ROLE,
        frozenset({"iam:role"}),
        projection=PermissionProjection.ROLE,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "sts:AssumeRoleWithSAML",
        ek.CAN_ASSUME_ROLE_WITH_SAML,
        frozenset(),
        projection=PermissionProjection.ROLE,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "sts:AssumeRoleWithWebIdentity",
        ek.CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
        frozenset(),
        projection=PermissionProjection.ROLE,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "sts:GetFederationToken",
        ek.CAN_GET_FEDERATION_TOKEN,
        frozenset({"sts:federated-user"}),
        projection=PermissionProjection.PRINCIPAL,
        target=ActionTargetDefinition(
            mode="self",
            resource_path="federated-user/*",
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "sts:GetSessionToken",
        ek.CAN_GET_SESSION_TOKEN,
        frozenset({"sts:session-token"}),
        projection=PermissionProjection.PRINCIPAL,
        target=ActionTargetDefinition(
            mode="self",
            resource_path="session-token/*",
            account_local=True,
        ),
    ),
)
