import dlt

from .auth import (
    AWSAuth,
    AWSMultiProfileCredentials,
    AWSOrganizationProfileCredentials,
    AWSProfileCredentials,
    BucketPolicyConfiguration,
)
from .main import app
from .resources.account import all_resources as account_resources
from .resources.cloudformation import all_resources as cloudformation_resources
from .resources.ec2 import all_resources as ec2_resources
from .resources.eks import all_resources as eks_resources
from .resources.iam import all_resources as iam_resources
from .resources.kms import all_resources as kms_resources
from .resources.lambda_function import all_resources as lambda_resources
from .resources.organizations import all_resources as organization_resources
from .resources.s3 import all_resources as s3_resources
from .resources.ssm import all_resources as ssm_resources


@app.source(name="aws", max_table_nesting=0)
def source(
    credentials: AWSOrganizationProfileCredentials
    | AWSMultiProfileCredentials
    | AWSProfileCredentials = dlt.secrets.value,
    max_pool_connections: int = 50,
    connect_timeout: int = 5,
    read_timeout: int = 15,
    max_attempts: int = 3,
    bucket_policy: BucketPolicyConfiguration = dlt.config.value,
    validate_authentication: bool = False,
):
    """DLT source, defines AWS collection resources and transformers."""
    auth = AWSAuth(
        credentials,
        max_pool_connections=max_pool_connections,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        max_attempts=max_attempts,
    )
    if validate_authentication:
        auth.validate_management_authentication()

    account_resource_group = account_resources(auth)
    # bucket_policy = bucket_policy(auth)
    accounts_resource, regions_resource = account_resource_group
    organization_resource_group = (
        organization_resources(auth)
        if not isinstance(credentials, AWSMultiProfileCredentials)
        else ()
    )

    return (
        *account_resource_group,
        *ec2_resources(regions_resource, auth),
        *kms_resources(regions_resource, auth),
        *lambda_resources(regions_resource, auth),
        *ssm_resources(regions_resource, auth),
        *s3_resources(
            accounts_resource,
            auth,
            bucket_policy,
        ),
        *iam_resources(accounts_resource, auth),
        *eks_resources(accounts_resource, auth),
        *cloudformation_resources(regions_resource, auth),
        *organization_resource_group,
    )
