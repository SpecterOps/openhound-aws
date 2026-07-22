from openhound_aws.kinds import edges as ek

from .types import ActionTargetDefinition, PermissionDefinition


STS_PERMISSION_DEFINITIONS = (
    PermissionDefinition("sts:AssumeRole", ek.CAN_ASSUME_ROLE, frozenset({"iam:role"})),
    PermissionDefinition(
        "sts:AssumeRoleWithSAML", ek.CAN_ASSUME_ROLE_WITH_SAML, frozenset()
    ),
    PermissionDefinition(
        "sts:AssumeRoleWithWebIdentity",
        ek.CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
        frozenset(),
    ),
    PermissionDefinition(
        "sts:GetFederationToken",
        ek.CAN_GET_FEDERATION_TOKEN,
        frozenset({"sts:federated-user"}),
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
        target=ActionTargetDefinition(
            mode="self",
            resource_path="session-token/*",
            account_local=True,
        ),
    ),
)
