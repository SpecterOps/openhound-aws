"""Node and edge kind enumerations and shared type definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, TypedDict

# ---------------------------------------------------------------------------
# Permission check result
# ---------------------------------------------------------------------------


class PermissionOutcome(StrEnum):
    """Why a permission check resolved the way it did.

    AWS produces semantically distinct "no" outcomes that matter for attack-path
    analysis: an explicit deny is a durable control (bypass means editing a
    policy), an implicit deny means nothing grants it (bypass means adding a
    permission), and a ceiling clip means an identity grant exists but a boundary
    or SCP/RCP guardrail removes it (bypass means changing the guardrail).
    """

    ALLOWED = "ALLOWED"
    EXPLICIT_DENY = "EXPLICIT_DENY"
    IMPLICIT_DENY = "IMPLICIT_DENY"
    DENIED_BY_BOUNDARY = "DENIED_BY_BOUNDARY"
    DENIED_BY_SCP = "DENIED_BY_SCP"


@dataclass(frozen=True)
class PermissionCheckResult:
    """Result of checking if a principal can perform an action on a resource."""

    allowed: bool
    denied: bool = False
    conditions: list[dict[str, Any]] = field(default_factory=list)
    allow_sources: list[str] = field(default_factory=list)
    deny_sources: list[str] = field(default_factory=list)
    # Why the check resolved this way (attack-path enrichment). ``.allowed`` and
    # ``.denied`` keep their exact prior meaning; ``outcome`` is additive.
    outcome: PermissionOutcome = PermissionOutcome.IMPLICIT_DENY
    # The ARN of the policy/guardrail responsible for a deny outcome (the
    # explicit-deny source, or the blocking boundary/SCP), when known.
    blocking_source: str | None = None


@dataclass(frozen=True)
class TrustCheckResult:
    """Result of checking if a role's trust policy allows a principal."""

    trusted: bool
    conditions: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Node kinds
# ---------------------------------------------------------------------------

class NodeKind(StrEnum):
    """All AWS node types in the OpenGraph schema."""

    AWS_ORGANIZATION = "AWS_Organization"
    AWS_ACCOUNT = "AWS_Account"
    AWS_USER = "AWS_User"
    AWS_GROUP = "AWS_Group"
    AWS_ROLE = "AWS_Role"
    AWS_POLICY = "AWS_Policy"
    AWS_SERVICE_CONTROL_POLICY = "AWS_ServiceControlPolicy"
    AWS_RESOURCE_CONTROL_POLICY = "AWS_ResourceControlPolicy"
    AWS_S3_BUCKET = "AWS_S3Bucket"
    AWS_S3_OBJECT = "AWS_S3Object"
    AWS_CLOUDFORMATION_STACK = "AWS_CloudFormationStack"
    AWS_SAML_PROVIDER = "AWS_SAMLProvider"
    AWS_OIDC_PROVIDER = "AWS_OIDCProvider"
    AWS_EC2_INSTANCE = "AWS_EC2Instance"
    AWS_EKS_CLUSTER = "AWS_EKSCluster"
    AWS_EKS_NODE_GROUP = "AWS_EKSNodeGroup"
    AWS_KMS_KEY = "AWS_KMSKey"
    AWS_LAMBDA_FUNCTION = "AWS_LambdaFunction"
    AWS_SSM_PARAMETER = "AWS_SSMParameter"


# ---------------------------------------------------------------------------
# Edge kinds
# ---------------------------------------------------------------------------

class EdgeKind(StrEnum):
    """All AWS edge types in the OpenGraph schema."""

    # -- Structural edges --
    AWS_CONTAINS = "AWS_Contains"
    AWS_MEMBER_OF = "AWS_MemberOf"
    AWS_HAS_POLICY = "AWS_HasPolicy"
    AWS_HAS_MEMBER = "AWS_HasMember"
    AWS_HAS_SCP = "AWS_HasSCP"
    AWS_HAS_RCP = "AWS_HasRCP"
    AWS_ATTACHED_TO = "AWS_AttachedTo"
    AWS_TRUSTS = "AWS_Trusts"
    AWS_TRUSTED_BY = "AWS_TrustedBy"
    AWS_TRUSTS_SAML_PROVIDER = "AWS_TrustsSAMLProvider"
    AWS_TRUSTS_OIDC_PROVIDER = "AWS_TrustsOIDCProvider"
    AWS_RUNS_AS = "AWS_RunsAs"

    # -- Policy manipulation attack edges --
    AWS_CAN_SET_DEFAULT_POLICY_VERSION = "AWS_CanSetDefaultPolicyVersion"
    AWS_CAN_ATTACH_USER_POLICY = "AWS_CanAttachUserPolicy"
    AWS_CAN_ATTACH_GROUP_POLICY = "AWS_CanAttachGroupPolicy"
    AWS_CAN_ATTACH_ROLE_POLICY = "AWS_CanAttachRolePolicy"
    AWS_CAN_DETACH_USER_POLICY = "AWS_CanDetachUserPolicy"
    AWS_CAN_DETACH_GROUP_POLICY = "AWS_CanDetachGroupPolicy"
    AWS_CAN_DETACH_ROLE_POLICY = "AWS_CanDetachRolePolicy"
    AWS_CAN_PUT_USER_POLICY = "AWS_CanPutUserPolicy"
    AWS_CAN_PUT_GROUP_POLICY = "AWS_CanPutGroupPolicy"
    AWS_CAN_PUT_ROLE_POLICY = "AWS_CanPutRolePolicy"
    AWS_CAN_DELETE_USER_POLICY = "AWS_CanDeleteUserPolicy"
    AWS_CAN_DELETE_GROUP_POLICY = "AWS_CanDeleteGroupPolicy"
    AWS_CAN_DELETE_ROLE_POLICY = "AWS_CanDeleteRolePolicy"

    # -- Composite escalation edges (policy manipulation + assume) --
    # Update a role's policy — inline (iam:PutRolePolicy) or attached
    # (iam:AttachRolePolicy) — on a role the principal can assume (or on
    # itself) where that role has no capping permissions boundary -> account
    # takeover. Targets the account root; the updatable role(s) are recorded in
    # the ``updatable_principals`` property and the usable update methods in
    # ``methods``.
    AWS_CAN_UPDATE_POLICY_AND_ASSUME_ADMIN_ROLE = "AWS_CanUpdatePolicyAndAssumeAdminRole"
    AWS_CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME = "AWS_CanUpdateAssumeRolePolicyAndAssume"
    # Create a fresh self-trusting admin role and assume it directly
    # (iam:CreateRole + attach admin to role/* + sts:AssumeRole) -> account takeover.
    AWS_CAN_CREATE_AND_ASSUME_ADMIN_ROLE = "AWS_CanCreateAndAssumeAdminRole"
    # Single merged "create an admin role and pass it to a service" edge.
    # The per-service AWS_CanCreateAndPass*AdminRole constituents below are
    # merged into this and suppressed; the usable services are recorded in the
    # ``services`` / ``methods`` properties.
    AWS_CAN_CREATE_AND_PASS_ADMIN_ROLE = "AWS_CanCreateAndPassAdminRole"

    # -- Permissions boundary attack edges --
    AWS_CAN_PUT_USER_PERMISSIONS_BOUNDARY = "AWS_CanPutUserPermissionsBoundary"
    AWS_CAN_PUT_ROLE_PERMISSIONS_BOUNDARY = "AWS_CanPutRolePermissionsBoundary"
    AWS_CAN_DELETE_USER_PERMISSIONS_BOUNDARY = "AWS_CanDeleteUserPermissionsBoundary"
    AWS_CAN_DELETE_ROLE_PERMISSIONS_BOUNDARY = "AWS_CanDeleteRolePermissionsBoundary"

    # -- Group & user lifecycle attack edges --
    AWS_CAN_ADD_USER_TO_GROUP = "AWS_CanAddUserToGroup"
    AWS_CAN_REMOVE_USER_FROM_GROUP = "AWS_CanRemoveUserFromGroup"
    AWS_CAN_CREATE_GROUP = "AWS_CanCreateGroup"
    AWS_CAN_DELETE_GROUP = "AWS_CanDeleteGroup"
    AWS_CAN_CREATE_USER = "AWS_CanCreateUser"
    AWS_CAN_DELETE_USER = "AWS_CanDeleteUser"

    # -- Credential manipulation attack edges --
    AWS_CAN_CREATE_ACCESS_KEY = "AWS_CanCreateAccessKey"
    AWS_CAN_DELETE_ACCESS_KEY = "AWS_CanDeleteAccessKey"
    AWS_CAN_UPDATE_ACCESS_KEY = "AWS_CanUpdateAccessKey"
    AWS_CAN_CREATE_LOGIN_PROFILE = "AWS_CanCreateLoginProfile"
    AWS_CAN_UPDATE_LOGIN_PROFILE = "AWS_CanUpdateLoginProfile"
    AWS_CAN_DELETE_LOGIN_PROFILE = "AWS_CanDeleteLoginProfile"
    AWS_CAN_CREATE_SERVICE_SPECIFIC_CREDENTIAL = "AWS_CanCreateServiceSpecificCredential"
    AWS_CAN_RESET_SERVICE_SPECIFIC_CREDENTIAL = "AWS_CanResetServiceSpecificCredential"
    AWS_CAN_DELETE_SERVICE_SPECIFIC_CREDENTIAL = "AWS_CanDeleteServiceSpecificCredential"
    AWS_CAN_UPLOAD_SSH_PUBLIC_KEY = "AWS_CanUploadSSHPublicKey"
    AWS_CAN_DELETE_SSH_PUBLIC_KEY = "AWS_CanDeleteSSHPublicKey"
    AWS_CAN_UPDATE_SSH_PUBLIC_KEY = "AWS_CanUpdateSSHPublicKey"

    # -- MFA attack edges --
    AWS_CAN_DEACTIVATE_MFA_DEVICE = "AWS_CanDeactivateMFADevice"
    AWS_CAN_DELETE_VIRTUAL_MFA_DEVICE = "AWS_CanDeleteVirtualMFADevice"
    AWS_CAN_RESYNC_MFA_DEVICE = "AWS_CanResyncMFADevice"
    AWS_CAN_ENABLE_MFA_DEVICE = "AWS_CanEnableMFADevice"
    AWS_CAN_CREATE_VIRTUAL_MFA_DEVICE = "AWS_CanCreateVirtualMFADevice"

    # -- Role trust policy attack edges --
    AWS_CAN_UPDATE_ASSUME_ROLE_POLICY = "AWS_CanUpdateAssumeRolePolicy"
    AWS_CAN_CREATE_ROLE = "AWS_CanCreateRole"
    AWS_CAN_DELETE_ROLE = "AWS_CanDeleteRole"

    # -- Cross-account role trust edges --
    AWS_HAS_EXTERNAL_ROLE_TRUST = "AWS_HasExternalRoleTrust"

    # -- STS / Role assumption attack edges --
    AWS_CAN_ASSUME_ROLE = "AWS_CanAssumeRole"
    AWS_CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE = "AWS_CanCreateOIDCProviderAndAssumeRole"
    AWS_CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE = "AWS_CanCreateSAMLProviderAndAssumeRole"
    AWS_CAN_ASSUME_ROLE_WITH_SAML = "AWS_CanAssumeRoleWithSAML"
    AWS_CAN_ASSUME_ROLE_WITH_WEB_IDENTITY = "AWS_CanAssumeRoleWithWebIdentity"
    AWS_CAN_GET_FEDERATION_TOKEN = "AWS_CanGetFederationToken"
    AWS_CAN_GET_SESSION_TOKEN = "AWS_CanGetSessionToken"

    # -- Federation provider attack edges --
    AWS_CAN_UPDATE_SAML_PROVIDER = "AWS_CanUpdateSAMLProvider"
    AWS_CAN_CREATE_SAML_PROVIDER = "AWS_CanCreateSAMLProvider"
    AWS_CAN_DELETE_SAML_PROVIDER = "AWS_CanDeleteSAMLProvider"
    AWS_CAN_UPDATE_OIDC_PROVIDER_THUMBPRINT = "AWS_CanUpdateOIDCProviderThumbprint"
    AWS_CAN_ADD_CLIENT_ID_TO_OIDC_PROVIDER = "AWS_CanAddClientIDToOIDCProvider"
    AWS_CAN_REMOVE_CLIENT_ID_FROM_OIDC_PROVIDER = "AWS_CanRemoveClientIDFromOIDCProvider"
    AWS_CAN_CREATE_OIDC_PROVIDER = "AWS_CanCreateOIDCProvider"
    AWS_CAN_DELETE_OIDC_PROVIDER = "AWS_CanDeleteOIDCProvider"

    # -- Wildcard-resource IAM management primitives (resource
    # ``arn:aws:iam::{account}:role/*``). The CreateAndPass admin composite
    # needs to assert authority to create+manage a *new* role at any name —
    # which iam-ape only confirms via the wildcard pattern. (iam:PassRole on
    # role/* is evaluated on demand by that composite, not materialised.)
    AWS_CAN_ATTACH_ROLE_POLICY_WILDCARD = "AWS_CanAttachRolePolicyWildcard"
    AWS_CAN_PUT_ROLE_POLICY_WILDCARD = "AWS_CanPutRolePolicyWildcard"

    # -- PassRole (iam:PassRole + service create action → target role) --
    AWS_CAN_PASS_ROLE_VIA_EC2 = "AWS_CanPassRoleViaEC2"
    AWS_CAN_PASS_ROLE_VIA_EC2_ASSOCIATION = "AWS_CanPassRoleViaEC2Association"
    AWS_CAN_PASS_ROLE_VIA_LAMBDA_UPDATE = "AWS_CanPassRoleViaLambdaUpdate"
    AWS_CAN_PASS_ROLE_VIA_CLOUDFORMATION_UPDATE = "AWS_CanPassRoleViaCloudFormationUpdate"
    AWS_CAN_PASS_ROLE_VIA_SSM_ASSOCIATION = "AWS_CanPassRoleViaSSMAssociation"
    AWS_CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING = "AWS_CanPassRoleViaSSMAssociationExisting"
    # The single traversable edge a user reads: a principal can pass this role to
    # one or more services and gain it. The ``AWS_CanPassRoleVia*`` kinds above
    # are its non-traversable per-service constituents — consumed and then
    # suppressed by CanPassRoleToServiceEdgeProcessor, which records the usable
    # services in the merged edge's ``services`` / ``methods`` properties.
    AWS_CAN_PASS_ROLE_TO_SERVICE = "AWS_CanPassRoleToService"

    # -- S3 attack edges --
    AWS_CAN_DELETE_BUCKET = "AWS_CanDeleteBucket"
    AWS_CAN_DELETE_BUCKET_POLICY = "AWS_CanDeleteBucketPolicy"
    AWS_CAN_DELETE_OBJECT = "AWS_CanDeleteObject"
    AWS_CAN_GET_BUCKET_ACL = "AWS_CanGetBucketACL"
    AWS_CAN_GET_BUCKET_POLICY = "AWS_CanGetBucketPolicy"
    AWS_CAN_GET_OBJECT = "AWS_CanGetObject"
    AWS_CAN_GET_OBJECT_ACL = "AWS_CanGetObjectACL"
    AWS_CAN_LIST_ALL_MY_BUCKETS = "AWS_CanListAllMyBuckets"
    AWS_CAN_LIST_BUCKET = "AWS_CanListBucket"
    AWS_CAN_PUT_ACCOUNT_PUBLIC_ACCESS_BLOCK = "AWS_CanPutAccountPublicAccessBlock"
    AWS_CAN_PUT_BUCKET_ACL = "AWS_CanPutBucketACL"
    AWS_CAN_PUT_BUCKET_OWNERSHIP_CONTROLS = "AWS_CanPutBucketOwnershipControls"
    AWS_CAN_PUT_BUCKET_POLICY = "AWS_CanPutBucketPolicy"
    AWS_CAN_PUT_BUCKET_PUBLIC_ACCESS_BLOCK = "AWS_CanPutBucketPublicAccessBlock"
    AWS_CAN_PUT_OBJECT = "AWS_CanPutObject"
    AWS_CAN_PUT_OBJECT_ACL = "AWS_CanPutObjectACL"

    # -- S3 meta edges (consolidate constituent edges when all prerequisites exist) --
    AWS_S3_OBJECT_READ = "AWS_S3ObjectRead"
    AWS_S3_OBJECT_WRITE = "AWS_S3ObjectWrite"
    AWS_S3_OBJECT_ALL = "AWS_S3ObjectAll"
    AWS_S3_BUCKET_READ = "AWS_S3BucketRead"
    AWS_S3_BUCKET_WRITE = "AWS_S3BucketWrite"
    AWS_S3_BUCKET_ALL = "AWS_S3BucketAll"

    # -- KMS attack edges --
    AWS_CAN_CREATE_KMS_GRANT = "AWS_CanCreateKMSGrant"
    AWS_CAN_DECRYPT_KMS_KEY = "AWS_CanDecryptKMSKey"
    AWS_CAN_DISABLE_KMS_KEY = "AWS_CanDisableKMSKey"
    AWS_CAN_ENCRYPT_KMS_KEY = "AWS_CanEncryptKMSKey"
    AWS_CAN_GENERATE_KMS_DATA_KEY = "AWS_CanGenerateKMSDataKey"
    AWS_CAN_LIST_KMS_KEYS = "AWS_CanListKMSKeys"
    AWS_CAN_MODIFY_KMS_KEY_POLICY = "AWS_CanModifyKMSKeyPolicy"
    AWS_CAN_SCHEDULE_KMS_KEY_DELETION = "AWS_CanScheduleKMSKeyDeletion"
    AWS_CAN_SELF_GRANT_KMS_OPS = "AWS_CanSelfGrantKMSOps"

    # -- KMS meta edges --
    AWS_KMS_KEY_READ = "AWS_KMSKeyRead"
    AWS_KMS_KEY_ALL = "AWS_KMSKeyAll"

    # -- SSM attack edges --
    AWS_CAN_CREATE_SSM_ASSOCIATION = "AWS_CanCreateSSMAssociation"
    AWS_CAN_CREATE_SSM_DOCUMENT = "AWS_CanCreateSSMDocument"
    AWS_CAN_GET_PARAMETER = "AWS_CanGetParameter"
    AWS_CAN_PUT_PARAMETER = "AWS_CanPutParameter"
    AWS_CAN_DELETE_PARAMETER = "AWS_CanDeleteParameter"

    # -- Lambda attack edges --
    AWS_CAN_ADD_LAMBDA_PERMISSION = "AWS_CanAddLambdaPermission"
    AWS_CAN_CREATE_LAMBDA_EVENT_SOURCE = "AWS_CanCreateLambdaEventSource"
    AWS_CAN_PASS_ROLE_VIA_LAMBDA = "AWS_CanPassRoleViaLambda"
    AWS_CAN_DELETE_LAMBDA_FUNCTION = "AWS_CanDeleteLambdaFunction"
    AWS_CAN_INVOKE_LAMBDA_FUNCTION = "AWS_CanInvokeLambdaFunction"
    AWS_CAN_REMOVE_LAMBDA_PERMISSION = "AWS_CanRemoveLambdaPermission"
    AWS_CAN_UPDATE_LAMBDA_CODE = "AWS_CanUpdateLambdaCode"
    AWS_CAN_UPDATE_LAMBDA_CONFIGURATION = "AWS_CanUpdateLambdaConfiguration"
    AWS_CAN_UPDATE_LAMBDA_URL_CONFIG = "AWS_CanUpdateLambdaURLConfig"
    AWS_CAN_CREATE_LAMBDA_FUNCTION = "AWS_CanCreateLambdaFunction"
    AWS_CAN_CREATE_AND_PASS_LAMBDA_ADMIN_ROLE = "AWS_CanCreateAndPassLambdaAdminRole"

    # -- Lambda meta edges --
    AWS_LAMBDA_FUNCTION_WRITE = "AWS_LambdaFunctionWrite"
    AWS_LAMBDA_FUNCTION_ALL = "AWS_LambdaFunctionAll"

    # -- EC2 attack edges --
    AWS_CAN_MODIFY_EC2_INSTANCE_ATTRIBUTE = "AWS_CanModifyEC2InstanceAttribute"
    AWS_CAN_ASSOCIATE_IAM_INSTANCE_PROFILE = "AWS_CanAssociateIAMInstanceProfile"
    AWS_CAN_REPLACE_IAM_INSTANCE_PROFILE_ASSOCIATION = "AWS_CanReplaceIAMInstanceProfileAssociation"
    AWS_CAN_GET_PASSWORD_DATA = "AWS_CanGetPasswordData"
    AWS_EC2_CAN_VOLUME_SWAP = "AWS_EC2CanVolumeSwap"
    AWS_CAN_DISASSOCIATE_IAM_INSTANCE_PROFILE = "AWS_CanDisassociateIAMInstanceProfile"
    AWS_CAN_TERMINATE_INSTANCES = "AWS_CanTerminateInstances"
    AWS_CAN_CREATE_SNAPSHOT = "AWS_CanCreateSnapshot"
    AWS_CAN_CREATE_IMAGE = "AWS_CanCreateImage"
    AWS_CAN_RUN_INSTANCES = "AWS_CanRunInstances"
    AWS_CAN_CREATE_AND_PASS_EC2_ADMIN_ROLE = "AWS_CanCreateAndPassEC2AdminRole"

    # -- SSM instance-targeting edges --
    AWS_SSM_CAN_SEND_COMMAND = "AWS_SSMCanSendCommand"
    AWS_SSM_CAN_START_SESSION = "AWS_SSMCanStartSession"

    # -- CloudFormation attack edges --
    AWS_CAN_CREATE_CLOUDFORMATION_STACK = "AWS_CanCreateCloudFormationStack"
    AWS_CAN_UPDATE_CLOUDFORMATION_STACK = "AWS_CanUpdateCloudFormationStack"
    AWS_CAN_PASS_ROLE_VIA_CLOUDFORMATION = "AWS_CanPassRoleViaCloudFormation"
    AWS_CAN_CREATE_AND_PASS_CLOUDFORMATION_ADMIN_ROLE = "AWS_CanCreateAndPassCloudFormationAdminRole"

    # -- EKS attack edges --
    AWS_CLUSTER_HAS_NODE_GROUP = "AWS_ClusterHasNodeGroup"
    AWS_NODE_GROUP_HAS_ROLE = "AWS_NodeGroupHasRole"
    AWS_CAN_ASSUME_ROLE_VIA_IRSA = "AWS_CanAssumeRoleViaIRSA"
    AWS_CAN_ASSUME_ROLE_VIA_POD_IDENTITY = "AWS_CanAssumeRoleViaPodIdentity"
    AWS_CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY = "AWS_CanCreateAndAssociateEKSAccessEntry"
    AWS_CAN_PASS_ROLE_VIA_EKS_NODE_GROUP = "AWS_CanPassRoleViaEKSNodeGroup"
    AWS_CAN_CREATE_AND_PASS_EKS_NODE_GROUP_ADMIN_ROLE = "AWS_CanCreateAndPassEKSNodeGroupAdminRole"
    AWS_CAN_CREATE_EKS_NODEGROUP = "AWS_CanCreateEKSNodegroup"
    AWS_CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION = "AWS_CanCreateEKSPodIdentityAssociation"

# ---------------------------------------------------------------------------
# TypedDicts for raw AWS data
# ---------------------------------------------------------------------------

class AuthDetailsData(TypedDict, total=False):
    """Shape of the data returned by get-account-authorization-details."""

    UserDetailList: list[dict[str, Any]]
    GroupDetailList: list[dict[str, Any]]
    RoleDetailList: list[dict[str, Any]]
    Policies: list[dict[str, Any]]


class EC2Data(TypedDict, total=False):
    """Data collected from EC2 DescribeInstances across regions."""

    AccountId: str
    Instances: list[dict[str, Any]]


class S3Data(TypedDict, total=False):
    """Data collected from S3 for an AWS account.

    Each bucket dict contains: ``Name``, ``Arn``, ``CreationDate``, ``Region``,
    ``BucketPolicy``, ``Acl``, ``PublicAccessBlock``, ``OwnershipControls``, ``Tags``.
    """

    AccountId: str
    Buckets: list[dict[str, Any]]
    AccountPublicAccessBlock: dict[str, Any]


class KMSData(TypedDict, total=False):
    """Data collected from KMS for an AWS account.

    Each key dict contains: ``KeyId``, ``Arn``, ``KeyState``, ``KeyManager``,
    ``KeySpec``, ``KeyUsage``, ``Origin``, ``Description``, ``CreationDate``,
    ``Enabled``, ``MultiRegion``, ``KeyPolicy`` (parsed JSON), ``Grants``
    (list of grant dicts), ``Aliases`` (list of alias dicts), ``Tags``
    (list of tag dicts), ``KeyRotationEnabled`` (bool).
    """

    AccountId: str
    Keys: list[dict[str, Any]]


class LambdaData(TypedDict, total=False):
    """Data collected from Lambda for an AWS account.

    Each function dict contains configuration from ``list_functions``:
    ``FunctionName``, ``FunctionArn``, ``Runtime``, ``Role``, ``Handler``,
    ``CodeSize``, ``Description``, ``Timeout``, ``MemorySize``,
    ``LastModified``, ``CodeSha256``, ``Layers``, ``Environment``,
    ``KMSKeyArn``, ``Tags``.

    Enriched per-function with ``Policy`` (resource-based policy JSON from
    ``get_policy``) and ``FunctionUrlConfig`` (from ``get_function_url_config``).
    """

    AccountId: str
    Functions: list[dict[str, Any]]


class SSMData(TypedDict, total=False):
    """Data collected from SSM Parameter Store for an AWS account.

    Each parameter dict contains metadata from ``describe_parameters``:
    ``Name``, ``ARN``, ``Type``, ``Tier``, ``Version``, ``LastModifiedDate``,
    ``Description``, ``DataType``, ``Region``, ``Tags``.

    ``ManagedInstances`` contains output from ``describe_instance_information``:
    ``InstanceId``, ``PlatformType``, ``PingStatus``, ``Region``.
    """

    AccountId: str
    Parameters: list[dict[str, Any]]
    ManagedInstances: list[dict[str, Any]]


class OrganizationsData(TypedDict, total=False):
    """Data collected from AWS Organizations.

    Each policy dict in ``SCPPolicies`` / ``RCPPolicies`` contains:

    - ``Id``: Policy ID (e.g. ``p-FullAWSAccess``)
    - ``Arn``: Policy ARN
    - ``Name``: Policy name
    - ``Content``: JSON string of the policy document
    - ``AwsManaged``: bool
    - ``AccountIds``: list of resolved account IDs this policy applies to
    - ``Targets``: raw attach targets — a list of ``{TargetId, Type}`` where
      ``Type`` is ``ROOT``/``ORGANIZATIONAL_UNIT``/``ACCOUNT``. ``AccountIds`` is
      the flattened resolution of these; ``Targets`` preserves the attach level
      so the per-level SCP/RCP hierarchy (and ``FullAWSAccess`` detachment) can
      be reconstructed during evaluation.

    ``AccountOrgPaths`` maps each member account ID to its OU path
    string in AWS ``aws:PrincipalOrgPaths`` format
    (``o-org/r-root/ou-.../`` with trailing slash).
    """

    Organization: dict[str, Any]
    SCPPolicies: list[dict[str, Any]]
    RCPPolicies: list[dict[str, Any]]
    AccountOrgPaths: dict[str, str]


class EKSData(TypedDict, total=False):
    """Data collected from EKS for an AWS account.

    Each cluster dict contains output from ``describe_cluster``:
    ``name``, ``arn``, ``status``, ``version``, ``roleArn``,
    ``endpoint``, ``platformVersion``, ``kubernetesNetworkConfig``,
    ``logging``, ``identity`` (contains OIDC issuer URL).

    Each node group dict contains output from ``describe_nodegroup``:
    ``nodegroupName``, ``nodegroupArn``, ``clusterName``, ``nodeRole``,
    ``status``, ``scalingConfig``, ``instanceTypes``, ``subnets``,
    ``amiType``, ``capacityType``, ``Region``.

    ``AccessEntries`` contains enriched ``describe_access_entry`` output:
    ``clusterName``, ``principalArn``, ``type``, ``kubernetesGroups``,
    ``accessPolicies`` (from ``list_associated_access_policies``).

    ``PodIdentityAssociations`` contains ``describe_pod_identity_association``
    output: ``clusterName``, ``namespace``, ``serviceAccount``, ``roleArn``.
    """

    AccountId: str
    Clusters: list[dict[str, Any]]
    NodeGroups: list[dict[str, Any]]
    AccessEntries: list[dict[str, Any]]
    PodIdentityAssociations: list[dict[str, Any]]


class CloudFormationStackResource(TypedDict):
    """A resource managed by a CloudFormation stack."""

    LogicalResourceId: str
    PhysicalResourceId: str
    ResourceType: str
    ResourceStatus: str


class CloudFormationStackDetail(TypedDict, total=False):
    """Detail record for a single CloudFormation stack."""

    StackName: str
    StackId: str
    RoleARN: str
    Capabilities: list[str]
    StackStatus: str
    Tags: list[dict[str, str]]
    Resources: list[CloudFormationStackResource]


class CloudFormationData(TypedDict, total=False):
    """Data collected from CloudFormation for an AWS account."""

    AccountId: str
    Region: str
    Stacks: list[CloudFormationStackDetail]
