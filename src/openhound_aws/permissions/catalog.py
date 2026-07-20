from dataclasses import dataclass

from openhound_aws.kinds import edges as ek


@dataclass(frozen=True, slots=True)
class PermissionDefinition:
    action: str
    edge_kind: str | None
    resource_types: frozenset[str]


PERMISSION_DEFINITIONS = (
    # cloudformation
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
        "cloudformation:CreateStackInstances", None, frozenset({"aws:account"})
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
    # ec2
    PermissionDefinition(
        "ec2:AssociateIamInstanceProfile",
        ek.CAN_ASSOCIATE_IAM_INSTANCE_PROFILE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:AttachVolume", ek.CAN_ATTACH_VOLUME, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:CreateImage", ek.CAN_CREATE_IMAGE, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:CreateSnapshot", ek.CAN_CREATE_SNAPSHOT, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:DetachVolume", ek.CAN_DETACH_VOLUME, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:DisassociateIamInstanceProfile",
        ek.CAN_DISASSOCIATE_IAM_INSTANCE_PROFILE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:GetPasswordData", ek.CAN_GET_PASSWORD_DATA, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:ModifyInstanceAttribute",
        ek.CAN_MODIFY_EC2_INSTANCE_ATTRIBUTE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:ReplaceIamInstanceProfileAssociation",
        ek.CAN_REPLACE_IAM_INSTANCE_PROFILE_ASSOCIATION,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:RequestSpotInstances",
        ek.CAN_REQUEST_SPOT_INSTANCES,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ec2:RunInstances", ek.CAN_RUN_INSTANCES, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "ec2:StartInstances", ek.CAN_START_INSTANCE, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:StopInstances", ek.CAN_STOP_INSTANCE, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:TerminateInstances",
        ek.CAN_TERMINATE_INSTANCES,
        frozenset({"ec2:instance"}),
    ),
    # eks
    PermissionDefinition(
        "eks:CreateNodegroup", ek.CAN_CREATE_EKS_NODEGROUP, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "eks:CreatePodIdentityAssociation",
        ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
        frozenset({"eks:cluster"}),
    ),
    # iam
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
        "iam:CreateGroup", ek.CAN_CREATE_GROUP, frozenset({"iam:group"})
    ),
    PermissionDefinition(
        "iam:CreateLoginProfile", ek.CAN_CREATE_LOGIN_PROFILE, frozenset({"iam:user"})
    ),
    PermissionDefinition(
        "iam:CreateOpenIDConnectProvider",
        ek.CAN_CREATE_OIDC_PROVIDER,
        frozenset({"iam:oidc-provider"}),
    ),
    PermissionDefinition(
        "iam:CreatePolicyVersion",
        ek.CAN_CREATE_POLICY_VERSION,
        frozenset({"iam:policy"}),
    ),
    PermissionDefinition("iam:CreateRole", ek.CAN_CREATE_ROLE, frozenset({"iam:role"})),
    PermissionDefinition(
        "iam:CreateSAMLProvider",
        ek.CAN_CREATE_SAML_PROVIDER,
        frozenset({"iam:saml-provider"}),
    ),
    PermissionDefinition(
        "iam:CreateServiceSpecificCredential",
        ek.CAN_CREATE_SERVICE_SPECIFIC_CREDENTIAL,
        frozenset({"iam:user"}),
    ),
    PermissionDefinition("iam:CreateUser", ek.CAN_CREATE_USER, frozenset({"iam:user"})),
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
        "iam:PassRole", ek.CAN_PASS_ROLE_TO_SERVICE, frozenset({"iam:role"})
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
    # kms
    PermissionDefinition(
        "kms:CreateGrant", ek.CAN_CREATE_KMS_GRANT, frozenset({"kms:key"})
    ),
    PermissionDefinition("kms:Decrypt", ek.CAN_DECRYPT_KMS_KEY, frozenset({"kms:key"})),
    PermissionDefinition(
        "kms:DisableKey", ek.CAN_DISABLE_KMS_KEY, frozenset({"kms:key"})
    ),
    PermissionDefinition("kms:Encrypt", ek.CAN_ENCRYPT_KMS_KEY, frozenset({"kms:key"})),
    PermissionDefinition(
        "kms:GenerateDataKey", ek.CAN_GENERATE_KMS_DATA_KEY, frozenset({"kms:key"})
    ),
    PermissionDefinition(
        "kms:ListKeys", ek.CAN_LIST_KMS_KEYS, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "kms:PutKeyPolicy", ek.CAN_MODIFY_KMS_KEY_POLICY, frozenset({"kms:key"})
    ),
    PermissionDefinition(
        "kms:ScheduleKeyDeletion",
        ek.CAN_SCHEDULE_KMS_KEY_DELETION,
        frozenset({"kms:key"}),
    ),
    # lambda
    PermissionDefinition(
        "lambda:AddPermission",
        ek.CAN_ADD_LAMBDA_PERMISSION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:CreateEventSourceMapping",
        ek.CAN_CREATE_LAMBDA_EVENT_SOURCE,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:CreateFunction",
        ek.CAN_CREATE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:DeleteFunction",
        ek.CAN_DELETE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:InvokeFunction",
        ek.CAN_INVOKE_LAMBDA_FUNCTION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:RemovePermission",
        ek.CAN_REMOVE_LAMBDA_PERMISSION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionCode",
        ek.CAN_UPDATE_LAMBDA_CODE,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionConfiguration",
        ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
        frozenset({"lambda:function"}),
    ),
    PermissionDefinition(
        "lambda:UpdateFunctionUrlConfig",
        ek.CAN_UPDATE_LAMBDA_URL_CONFIG,
        frozenset({"lambda:function"}),
    ),
    # s3
    PermissionDefinition(
        "s3:DeleteBucket", ek.CAN_DELETE_BUCKET, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:DeleteBucketPolicy", ek.CAN_DELETE_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:DeleteObject", ek.CAN_DELETE_OBJECT, frozenset({"s3:object"})
    ),
    PermissionDefinition(
        "s3:GetBucketAcl", ek.CAN_GET_BUCKET_ACL, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:GetBucketPolicy", ek.CAN_GET_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition("s3:GetObject", ek.CAN_GET_OBJECT, frozenset({"s3:object"})),
    PermissionDefinition(
        "s3:GetObjectAcl", ek.CAN_GET_OBJECT_ACL, frozenset({"s3:object"})
    ),
    PermissionDefinition(
        "s3:ListAllMyBuckets", ek.CAN_LIST_ALL_MY_BUCKETS, frozenset({"aws:account"})
    ),
    PermissionDefinition("s3:ListBucket", ek.CAN_LIST_BUCKET, frozenset({"s3:bucket"})),
    PermissionDefinition(
        "s3:PutAccountPublicAccessBlock",
        ek.CAN_PUT_ACCOUNT_PUBLIC_ACCESS_BLOCK,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "s3:PutBucketAcl", ek.CAN_PUT_BUCKET_ACL, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:PutBucketOwnershipControls",
        ek.CAN_PUT_BUCKET_OWNERSHIP_CONTROLS,
        frozenset({"s3:bucket"}),
    ),
    PermissionDefinition(
        "s3:PutBucketPolicy", ek.CAN_PUT_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:PutBucketPublicAccessBlock",
        ek.CAN_PUT_BUCKET_PUBLIC_ACCESS_BLOCK,
        frozenset({"s3:bucket"}),
    ),
    PermissionDefinition("s3:PutObject", ek.CAN_PUT_OBJECT, frozenset({"s3:object"})),
    PermissionDefinition(
        "s3:PutObjectAcl", ek.CAN_PUT_OBJECT_ACL, frozenset({"s3:object"})
    ),
    # ssm
    PermissionDefinition(
        "ssm:CreateAssociation",
        ek.CAN_CREATE_SSM_ASSOCIATION,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ssm:CreateDocument", ek.CAN_CREATE_SSM_DOCUMENT, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "ssm:DeleteParameter", ek.CAN_DELETE_PARAMETER, frozenset({"ssm:parameter"})
    ),
    PermissionDefinition(
        "ssm:GetParameter", ek.CAN_GET_PARAMETER, frozenset({"ssm:parameter"})
    ),
    PermissionDefinition(
        "ssm:PutParameter", ek.CAN_PUT_PARAMETER, frozenset({"ssm:parameter"})
    ),
    PermissionDefinition(
        "ssm:SendCommand", ek.SSM_CAN_SEND_COMMAND, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ssm:StartAutomationExecution",
        ek.CAN_START_SSM_AUTOMATION_EXECUTION,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ssm:StartSession", ek.SSM_CAN_START_SESSION, frozenset({"ec2:instance"})
    ),
    # sts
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
    ),
    PermissionDefinition(
        "sts:GetSessionToken",
        ek.CAN_GET_SESSION_TOKEN,
        frozenset({"sts:session-token"}),
    ),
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


def actions_for_resource_type(resource_type: str) -> frozenset[str]:
    return frozenset(
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if resource_type in definition.resource_types
        and definition.edge_kind is not None
    )
