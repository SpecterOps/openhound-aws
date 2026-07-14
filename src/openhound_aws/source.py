from typing import Union

import dlt

from .auth import (
    AWSAuth,
    AWSOrganizationProfileCredentials,
    AWSProfileCredentials,
)
from .main import app
from .models import (
    CloudFormationStack,
    CloudFormationStackSet,
    EC2Instance,
    EKSCluster,
    Group,
    KMSKey,
    LambdaFunction,
    OIDCProvider,
    Policy,
    Role,
    S3Bucket,
    S3Object,
    SAMLProvider,
    SSMParameter,
    User,
)
from .resources import (
    accounts,
    cloudformation_stack_resources,
    cloudformation_stack_sets,
    cloudformation_stacks,
    ec2_instances,
    eks,
    eks_cluster_access_entries,
    eks_node_groups,
    eks_pod_identity_associations,
    gaad,
    groups,
    inline_policies,
    kms_key_grants,
    kms_key_rotation_status,
    kms_key_tags,
    kms_keys,
    kms_resource_policies,
    lambda_functions,
    lambda_resource_policies,
    oidc_providers,
    organization_relationships,
    organizations,
    permission_boundaries,
    policies,
    policy_attachments,
    regions,
    resource_identity,
    resource_control_policies,
    roles,
    s3_account_public_access_blocks,
    s3_bucket_acls,
    s3_bucket_ownership_controls,
    s3_bucket_public_access_blocks,
    s3_bucket_tags,
    s3_buckets,
    s3_objects,
    s3_resource_policies,
    saml_providers,
    service_control_policies,
    ssm_managed_instances,
    ssm_parameters,
    users,
)


@app.source(name="aws", max_table_nesting=0)
def source(
    credentials: Union[
        AWSOrganizationProfileCredentials, AWSProfileCredentials
    ] = dlt.secrets.value,
    s3_max_objects_per_bucket: int = 0,
):
    """DLT source, defines AWS collection resources and transformers."""
    auth = AWSAuth(credentials)

    accounts_resource = accounts(auth)
    gaad_resource = accounts_resource | gaad(auth)
    # generic_resource = accounts_resource | resources(auth)
    eks_resource = accounts_resource | eks(auth)
    regions_resource = accounts_resource | regions(auth)
    kms_keys_resource = regions_resource | kms_keys(auth)
    s3_buckets_resource = accounts_resource | s3_buckets(auth)
    s3_objects_resource = s3_buckets_resource | s3_objects(
        auth, s3_max_objects_per_bucket
    )
    ec2_instances_resource = regions_resource | ec2_instances(auth)
    users_resource = gaad_resource | users(auth)
    groups_resource = gaad_resource | groups(auth)
    roles_resource = gaad_resource | roles(auth)
    policies_resource = gaad_resource | policies(auth)
    cloudformation_stacks_resource = regions_resource | cloudformation_stacks(
        auth
    )
    organizations_resource = organizations(auth.management_ctx)
    organization_relationships_resource = (
        organizations_resource
        | organization_relationships(auth.management_ctx)
    )
    lambda_resource = regions_resource | lambda_functions(auth)
    cloudformation_stack_sets_resource = (
        regions_resource | cloudformation_stack_sets(auth)
    )
    ssm_parameters_resource = regions_resource | ssm_parameters(auth)
    saml_providers_resource = accounts_resource | saml_providers(auth)
    oidc_providers_resource = accounts_resource | oidc_providers(auth)

    return (
        accounts_resource,
        regions_resource,
        # generic_resource,
        ec2_instances_resource,
        kms_keys_resource,
        kms_keys_resource | kms_key_grants(auth),
        kms_keys_resource | kms_key_tags(auth),
        kms_keys_resource | kms_key_rotation_status(auth),
        lambda_resource,
        ssm_parameters_resource,
        regions_resource | ssm_managed_instances(auth),
        s3_buckets_resource,
        s3_buckets_resource | s3_bucket_acls(auth),
        s3_buckets_resource | s3_bucket_public_access_blocks(auth),
        s3_buckets_resource | s3_bucket_ownership_controls(auth),
        s3_buckets_resource | s3_bucket_tags(auth),
        s3_objects_resource,
        accounts_resource | s3_account_public_access_blocks(auth),
        saml_providers_resource,
        oidc_providers_resource,
        users_resource,
        groups_resource,
        roles_resource,
        policies_resource,
        gaad_resource | policy_attachments(auth),
        gaad_resource | inline_policies(auth),
        gaad_resource | permission_boundaries(auth),
        eks_resource,
        eks_resource | eks_cluster_access_entries(auth),
        eks_resource | eks_node_groups(auth),
        eks_resource | eks_pod_identity_associations(auth),
        cloudformation_stacks_resource,
        cloudformation_stacks_resource | cloudformation_stack_resources(auth),
        cloudformation_stack_sets_resource,
        organizations_resource,
        organization_relationships_resource,
        service_control_policies(auth.management_ctx),
        resource_control_policies(auth.management_ctx),
        lambda_resource | lambda_resource_policies,
        kms_keys_resource | kms_resource_policies,
        s3_buckets_resource | s3_resource_policies,
        groups_resource
        | resource_identity(resource_type=Group.resource_type),
        users_resource | resource_identity(resource_type=User.resource_type),
        roles_resource | resource_identity(resource_type=Role.resource_type),
        policies_resource
        | resource_identity(resource_type=Policy.resource_type),
        ec2_instances_resource
        | resource_identity(resource_type=EC2Instance.resource_type),
        s3_buckets_resource
        | resource_identity(resource_type=S3Bucket.resource_type),
        s3_objects_resource
        | resource_identity(resource_type=S3Object.resource_type),
        lambda_resource
        | resource_identity(resource_type=LambdaFunction.resource_type),
        kms_keys_resource
        | resource_identity(resource_type=KMSKey.resource_type),
        cloudformation_stacks_resource
        | resource_identity(
            resource_type=CloudFormationStack.resource_type
        ),
        ssm_parameters_resource
        | resource_identity(resource_type=SSMParameter.resource_type),
        eks_resource
        | resource_identity(resource_type=EKSCluster.resource_type),
        cloudformation_stack_sets_resource
        | resource_identity(
            resource_type=CloudFormationStackSet.resource_type
        ),
        oidc_providers_resource
        | resource_identity(resource_type=OIDCProvider.resource_type),
        saml_providers_resource
        | resource_identity(resource_type=SAMLProvider.resource_type),
    )
