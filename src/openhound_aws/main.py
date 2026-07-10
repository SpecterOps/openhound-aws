from typing import Tuple

from dlt.extract.source import DltSource
from openhound.core.app import OpenHound
from openhound.core.collect import CollectContext
from openhound.core.convert import ConvertContext
from openhound.core.preproc import PreProcContext

from openhound_aws.lookup import AWSLookup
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

    resources = {
        # "resources": "resources",
        "users": "users",
        "groups": "groups",
        "roles": "roles",
        "policies": "policies",
        "inline_policies": "inline_policies",
        "policy_attachments": "policy_attachments",
        "organizations": "organizations",
        "permission_boundaries": "permission_boundaries",
        "kms_keys": "kms_keys",
        "s3_buckets": "s3_buckets",
        "resource_policies": "resource_policies",
        "organization_policies": "organization_policies",
        "lambda_functions": "lambda_functions",
        "ec2_instances": "ec2_instances",
        "cloudformation_stacks": "cloudformation_stacks",
    }
    return resources


@app.convert(lookup=AWSLookup)
def convert(ctx: ConvertContext) -> Tuple[DltSource, dict]:
    """Register a Typer CLI command that converts AWS resources into OpenGraph nodes and edges.

    Args:
        ctx (ConvertContext): Returns DLT pipeline context.
    """
    from openhound_aws.source import source as aws_source

    extras = {}

    return aws_source(), extras
