from typing import Union

import dlt

from .auth import (
    AWSAuth,
    AWSOrganizationProfileCredentials,
    AWSProfileCredentials,
)
from .main import app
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

    return (
        accounts_resource,
        regions_resource,
        # generic_resource,
        regions_resource | ec2_instances(auth),
        kms_keys_resource,
        kms_keys_resource | kms_key_grants(auth),
        kms_keys_resource | kms_key_tags(auth),
        kms_keys_resource | kms_key_rotation_status(auth),
        lambda_resource,
        regions_resource | ssm_parameters(auth),
        regions_resource | ssm_managed_instances(auth),
        s3_buckets_resource,
        s3_buckets_resource | s3_bucket_acls(auth),
        s3_buckets_resource | s3_bucket_public_access_blocks(auth),
        s3_buckets_resource | s3_bucket_ownership_controls(auth),
        s3_buckets_resource | s3_bucket_tags(auth),
        s3_buckets_resource | s3_objects(auth, s3_max_objects_per_bucket),
        accounts_resource | s3_account_public_access_blocks(auth),
        accounts_resource | saml_providers(auth),
        accounts_resource | oidc_providers(auth),
        gaad_resource | users(auth),
        gaad_resource | groups(auth),
        gaad_resource | roles(auth),
        gaad_resource | policies(auth),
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
    )
