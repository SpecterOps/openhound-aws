from openhound_aws.kinds import edges as ek

from .types import (
    ActionTargetDefinition,
    PermissionDefinition,
    PermissionEvaluationOwner,
)

SYNTHETIC_IAM_PRINCIPAL_TARGET_SUFFIXES = (":role/*", ":user/*")
SERVICE_LINKED_ROLE_ARN_MARKER = ":role/aws-service-role/"
SERVICE_LINKED_ROLE_IMMUTABLE_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
    }
)


def is_synthetic_iam_principal_target(resource_arn: str) -> bool:
    """Return whether an ARN is a lookup-only IAM principal wildcard."""
    return resource_arn.endswith(SYNTHETIC_IAM_PRINCIPAL_TARGET_SUFFIXES)


def is_unsupported_service_linked_role_action(
    action: str,
    resource_arn: str,
) -> bool:
    """Return whether IAM cannot apply the action to a service-linked role."""
    return (
        SERVICE_LINKED_ROLE_ARN_MARKER in resource_arn
        and action in SERVICE_LINKED_ROLE_IMMUTABLE_ACTIONS
    )


IAM_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "iam:AddClientIDToOpenIDConnectProvider",
        ek.CAN_ADD_CLIENT_ID_TO_OIDC_PROVIDER,
        frozenset({"iam:oidc-provider"}),
    ),
    PermissionDefinition(
        "iam:AddUserToGroup", ek.CAN_ADD_USER_TO_GROUP, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:AttachGroupPolicy", ek.CAN_ATTACH_GROUP_POLICY, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:AttachRolePolicy", ek.CAN_ATTACH_ROLE_POLICY, frozenset({"iam:role"})
    ),
    PermissionDefinition(
        "iam:AttachUserPolicy", ek.CAN_ATTACH_USER_POLICY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:CreateAccessKey", ek.CAN_CREATE_ACCESS_KEY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:CreateGroup",
        ek.CAN_CREATE_GROUP,
        frozenset({"iam:group"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="group/*",
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "iam:CreateLoginProfile", ek.CAN_CREATE_LOGIN_PROFILE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:CreateOpenIDConnectProvider",
        ek.CAN_CREATE_OIDC_PROVIDER,
        frozenset({"iam:oidc-provider"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="oidc-provider/*",
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "iam:CreatePolicyVersion",
        ek.CAN_CREATE_POLICY_VERSION,
        frozenset({"iam:policy"}),
    ),
    PermissionDefinition(
        "iam:CreateRole",
        ek.CAN_CREATE_ROLE,
        frozenset({"iam:role"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="role/*",
            action_scope="resource_type",
            preserve_evaluation_target=True,
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "iam:CreateSAMLProvider",
        ek.CAN_CREATE_SAML_PROVIDER,
        frozenset({"iam:saml-provider"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="saml-provider/*",
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "iam:CreateServiceSpecificCredential",
        ek.CAN_CREATE_SERVICE_SPECIFIC_CREDENTIAL,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:CreateUser",
        ek.CAN_CREATE_USER,
        frozenset({"iam:user"}),
        target=ActionTargetDefinition(
            mode="account",
            resource_path="user/*",
            action_scope="resource_type",
            preserve_evaluation_target=True,
            account_local=True,
        ),
    ),
    PermissionDefinition(
        "iam:CreateVirtualMFADevice",
        ek.CAN_CREATE_VIRTUAL_MFA_DEVICE,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:DeactivateMFADevice", ek.CAN_DEACTIVATE_MFA_DEVICE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:DeleteAccessKey", ek.CAN_DELETE_ACCESS_KEY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:DeleteGroup", ek.CAN_DELETE_GROUP, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:DeleteGroupPolicy", ek.CAN_DELETE_GROUP_POLICY, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:DeleteLoginProfile", ek.CAN_DELETE_LOGIN_PROFILE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:DeleteOpenIDConnectProvider",
        ek.CAN_DELETE_OIDC_PROVIDER,
        frozenset({"iam:oidc-provider"}),
    ),
    PermissionDefinition("iam:DeleteRole", ek.CAN_DELETE_ROLE, frozenset({"iam:role"})),
    PermissionDefinition(
        "iam:DeleteRolePermissionsBoundary",
        ek.CAN_DELETE_ROLE_PERMISSIONS_BOUNDARY,
        frozenset({"iam:role"}),
    ),
    PermissionDefinition(
        "iam:DeleteRolePolicy", ek.CAN_DELETE_ROLE_POLICY, frozenset({"iam:role"})
    ),
    PermissionDefinition(
        "iam:DeleteSAMLProvider",
        ek.CAN_DELETE_SAML_PROVIDER,
        frozenset({"iam:saml-provider"}),
    ),
    PermissionDefinition(
        "iam:DeleteSSHPublicKey", ek.CAN_DELETE_SSH_PUBLIC_KEY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:DeleteServiceSpecificCredential",
        ek.CAN_DELETE_SERVICE_SPECIFIC_CREDENTIAL,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition("iam:DeleteUser", ek.CAN_DELETE_USER, frozenset({"iam:user"})),
    PermissionDefinition(
        "iam:DeleteUserPermissionsBoundary",
        ek.CAN_DELETE_USER_PERMISSIONS_BOUNDARY,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:DeleteUserPolicy", ek.CAN_DELETE_USER_POLICY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:DeleteVirtualMFADevice",
        ek.CAN_DELETE_VIRTUAL_MFA_DEVICE,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:DetachGroupPolicy", ek.CAN_DETACH_GROUP_POLICY, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:DetachRolePolicy", ek.CAN_DETACH_ROLE_POLICY, frozenset({"iam:role"})
    ),
    PermissionDefinition(
        "iam:DetachUserPolicy", ek.CAN_DETACH_USER_POLICY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:EnableMFADevice", ek.CAN_ENABLE_MFA_DEVICE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:PassRole",
        ek.CAN_PASS_ROLE_TO_SERVICE,
        frozenset({"iam:role"}),
        evaluation_owner=PermissionEvaluationOwner.PRINCIPAL_MODEL,
    ),
    PermissionDefinition(
        "iam:PutGroupPolicy", ek.CAN_PUT_GROUP_POLICY, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:PutRolePermissionsBoundary",
        ek.CAN_PUT_ROLE_PERMISSIONS_BOUNDARY,
        frozenset({"iam:role"}),
    ),
    PermissionDefinition(
        "iam:PutRolePolicy", ek.CAN_PUT_ROLE_POLICY, frozenset({"iam:role"})
    ),
    PermissionDefinition(
        "iam:PutUserPermissionsBoundary",
        ek.CAN_PUT_USER_PERMISSIONS_BOUNDARY,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:PutUserPolicy", ek.CAN_PUT_USER_POLICY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:RemoveClientIDFromOpenIDConnectProvider",
        ek.CAN_REMOVE_CLIENT_ID_FROM_OIDC_PROVIDER,
        frozenset({"iam:oidc-provider"}),
    ),
    PermissionDefinition(
        "iam:RemoveUserFromGroup",
        ek.CAN_REMOVE_USER_FROM_GROUP,
        frozenset({"iam:group"}),
    ),
    PermissionDefinition(
        "iam:ResetServiceSpecificCredential",
        ek.CAN_RESET_SERVICE_SPECIFIC_CREDENTIAL,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition(
        "iam:ResyncMFADevice", ek.CAN_RESYNC_MFA_DEVICE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:SetDefaultPolicyVersion",
        ek.CAN_SET_DEFAULT_POLICY_VERSION,
        frozenset({"iam:policy"}),
    ),
    PermissionDefinition(
        "iam:UpdateAccessKey", ek.CAN_UPDATE_ACCESS_KEY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:UpdateAssumeRolePolicy",
        ek.CAN_UPDATE_ASSUME_ROLE_POLICY,
        frozenset({"iam:role"}),
    ),
    PermissionDefinition(
        "iam:UpdateLoginProfile", ek.CAN_UPDATE_LOGIN_PROFILE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:UpdateOpenIDConnectProviderThumbprint",
        ek.CAN_UPDATE_OIDC_PROVIDER_THUMBPRINT,
        frozenset({"iam:oidc-provider"}),
    ),
    PermissionDefinition(
        "iam:UpdateSAMLProvider",
        ek.CAN_UPDATE_SAML_PROVIDER,
        frozenset({"iam:saml-provider"}),
    ),
    PermissionDefinition(
        "iam:UpdateSSHPublicKey", ek.CAN_UPDATE_SSH_PUBLIC_KEY, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:UploadSSHPublicKey", ek.CAN_UPLOAD_SSH_PUBLIC_KEY, frozenset({"iam:user"})
    ),
)
