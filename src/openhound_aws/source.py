from collections.abc import Callable
from pathlib import Path
from typing import cast

import dlt

from .auth import (
    AWSAuth,
    AWSCredentials,
    BucketPolicyConfiguration,
    ConfigurationError,
    validate_collection_settings,
)
from .configure import MemberRoleSource, generated_config_file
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
from .survey import (
    DEFAULT_ROLE_SESSION_NAME,
    SurveyOnly,
    SurveySettings,
    survey_organization,
)


def resolve_aws_config_file(credentials: AWSCredentials, *, survey: bool) -> Path:
    """Pick the AWS config collection reads, surveying the organization if asked.

    This is the only place that knows about both stages: an operator-supplied
    ``aws_config_file`` is used as-is; otherwise ``collect`` surveys the
    organization and collection reads the survey output.
    """
    credentials.validate()
    if credentials.aws_config_file:
        return Path(credentials.aws_config_file).expanduser()
    if not survey:
        return generated_config_file()

    assert credentials.management_account_id is not None
    assert credentials.collector_assumed_role_name is not None
    config_path = survey_organization(
        SurveySettings(
            management_account_id=credentials.management_account_id,
            member_role_source=cast(MemberRoleSource, credentials.member_role_source),
            source_config_file=credentials.source_config_file,
            collector_assumed_role_name=credentials.collector_assumed_role_name,
            management_role_name=credentials.management_role_name,
            collector_profile_name=credentials.collector_profile_name,
            collector_assumed_role_session_name=(
                credentials.collector_assumed_role_session_name
                or DEFAULT_ROLE_SESSION_NAME
            ),
            runtime_auth_mode=credentials.runtime_auth_mode or "auto",
            credentials_file=credentials.credentials_file,
            endpoint_url=credentials.endpoint_url,
        )
    )
    if credentials.survey_only:
        raise SurveyOnly(config_path)
    return config_path


@app.source(name="aws", max_table_nesting=0)
def source(
    credentials: AWSCredentials = dlt.secrets.value,
    max_pool_connections: int = 50,
    connect_timeout: int = 5,
    read_timeout: int = 15,
    max_attempts: int = 10,
    bucket_policy: BucketPolicyConfiguration = dlt.config.value,
    survey: bool = False,
    on_authenticated: Callable[[AWSAuth], None] | None = None,
):
    """DLT source, defines AWS collection resources and transformers.

    ``survey`` is set only by ``collect``: it surveys the organization when no
    ``aws_config_file`` is configured and authenticates every profile up front.
    ``on_authenticated`` registers the inventory before authentication so the
    command can report failed calls even when no profile authenticates.
    """
    validate_collection_settings(
        max_pool_connections, connect_timeout, read_timeout, max_attempts
    )
    if bucket_policy.max_objects < 0:
        raise ConfigurationError(
            "sources.source.aws.bucket_policy.max_objects must be >= 0"
        )
    auth = AWSAuth(
        resolve_aws_config_file(credentials, survey=survey),
        credentials_file=credentials.credentials_file,
        endpoint_url=credentials.endpoint_url,
        max_pool_connections=max_pool_connections,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        max_attempts=max_attempts,
    )
    if survey:
        if on_authenticated is not None:
            on_authenticated(auth)
        auth.load()

    account_resource_group = account_resources(auth)
    # bucket_policy = bucket_policy(auth)
    accounts_resource, regions_resource = account_resource_group
    organization_resource_group = organization_resources(auth)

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
