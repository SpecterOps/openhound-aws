from .account import accounts, regions
from .cloudformation import (
    cloudformation_stack_resources,
    cloudformation_stack_sets,
    cloudformation_stacks,
)
from .common import resource_identity
from .ec2 import ec2_instances
from .eks import (
    eks,
    eks_cluster_access_entries,
    eks_node_groups,
    eks_pod_identity_associations,
)
from .iam import (
    gaad,
    groups,
    inline_policies,
    oidc_providers,
    permission_boundaries,
    policies,
    policy_attachments,
    roles,
    saml_providers,
    users,
)
from .kms import (
    kms_key_grants,
    kms_key_rotation_status,
    kms_key_tags,
    kms_keys,
    kms_resource_policies,
)
from .lambda_function import lambda_functions, lambda_resource_policies
from .organizations import (
    organization_relationships,
    organizations,
    resource_control_policies,
    service_control_policies,
)

# from .resource_explorer import resources
from .s3 import (
    s3_account_public_access_blocks,
    s3_bucket_acls,
    s3_bucket_ownership_controls,
    s3_bucket_public_access_blocks,
    s3_bucket_tags,
    s3_buckets,
    s3_objects,
    s3_resource_policies,
)
from .ssm import ssm_managed_instances, ssm_parameters

__all__ = [
    "accounts",
    "cloudformation_stack_resources",
    "cloudformation_stack_sets",
    "cloudformation_stacks",
    "ec2_instances",
    "eks",
    "eks_cluster_access_entries",
    "eks_node_groups",
    "eks_pod_identity_associations",
    "gaad",
    "groups",
    "inline_policies",
    "kms_key_grants",
    "kms_key_rotation_status",
    "kms_key_tags",
    "kms_keys",
    "kms_resource_policies",
    "lambda_functions",
    "lambda_resource_policies",
    "oidc_providers",
    "organization_relationships",
    "organizations",
    "permission_boundaries",
    "policies",
    "policy_attachments",
    "regions",
    "resource_identity",
    "resource_control_policies",
    # "resources",
    "roles",
    "s3_account_public_access_blocks",
    "s3_bucket_acls",
    "s3_bucket_ownership_controls",
    "s3_bucket_public_access_blocks",
    "s3_bucket_tags",
    "s3_buckets",
    "s3_objects",
    "s3_resource_policies",
    "saml_providers",
    "service_control_policies",
    "ssm_managed_instances",
    "ssm_parameters",
    "users",
]
