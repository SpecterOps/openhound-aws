from importlib import import_module
from typing import Tuple

from dlt.extract.source import DltSource
from openhound.core.app import OpenHound
from openhound.core.collect import CollectContext
from openhound.core.convert import ConvertContext
from openhound.core.preproc import PreProcContext

from openhound_aws.lookup import AWSLookup
from openhound_aws.preproc_compat import materialize_empty_resource_schemas
from openhound_aws.transforms import transforms

app = OpenHound("aws", source_kind="AWS", help="OpenGraph collector for AWS")


@app.collect()
def collect(ctx: CollectContext):
    """Register a Typer CLI command that collects AWS resources and stores them (filtered) on disk.

    Args:
        ctx (CollectContext): Returns DLT pipeline context.
    """
    from openhound_aws.source import source as aws_source

    return aws_source()


@app.preproc(transformer=transforms)
def preproc(ctx: PreProcContext):
    """Register a Typer CLI command that preprocesses AWS resources and builds lookup data.

    Args:
        ctx (PreProcContext): Returns DLT pipeline context.
    """

    # We'll patch the preprocessor to deal with empty rows
    # i.e. resources with no results
    import_module("openhound_aws.source")

    # Override the preprocessor with our own implementation, which creates
    materialize_empty_resource_schemas(ctx.pipeline, app.dlt_resources)

    return {
        "accounts": "accounts",
        "users": "users",
        "groups": "groups",
        "roles": "roles",
        "policies": "policies",
        "ec2_instances": "ec2_instances",
        "eks_clusters": "eks",
        "s3_buckets": "s3_buckets",
        "s3_objects": "s3_objects",
        "s3_account_public_access_blocks": "s3_account_public_access_blocks",
        "ssm_parameters": "ssm_parameters",
        "ssm_managed_instances": "ssm_managed_instances",
        "lambda_functions": "lambda_functions",
        "kms_keys": "kms_keys",
        "cloudformation_stacks": "cloudformation_stacks",
        "resources_with_identities": "resources_with_identities",
        "resource_policies": "resource_policies",
        "inline_policies": "inline_policies",
        "policy_attachments": "policy_attachments",
        "permission_boundaries": "permission_boundaries",
        "organizations": "organizations",
        "organization_relationships": "organization_relationships",
        "service_control_policies": "service_control_policies",
        "resource_control_policies": "resource_control_policies",
    }


@app.convert(lookup=AWSLookup)
def convert(ctx: ConvertContext):
    """Register a Typer CLI command that converts AWS resources into OpenGraph nodes and edges.

    Args:
        ctx (ConvertContext): Returns DLT pipeline context.
    """
    from openhound_aws.source import source as aws_source

    extras = {}

    return aws_source(), extras
