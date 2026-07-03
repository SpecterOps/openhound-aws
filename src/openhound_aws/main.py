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
        "resources": "resources",
        "users": "users",
        "groups": "groups",
        "roles": "roles",
        "policies": "policies",
        "inline_policies": "inline_policies",
        "policy_attachments": "policy_attachments",
        "user_group_memberships": "user_group_memberships",
        "organizations": "organizations",
        "permission_boundaries": "permission_boundaries",
        "s3_bucket_policies": "s3_bucket_policies",
        # "s3_bucket_tags": "s3_bucket_tags",
        # "s3_objects": "s3_objects",
        # "kms_key_policies": "kms_key_policies",
        # "kms_key_tags": "kms_key_tags",
        "lambda_functions": "lambda_functions",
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
