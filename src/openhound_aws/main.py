from typing import Tuple

from dlt.extract.source import DltSource
from openhound.core.app import OpenHound
from openhound.core.collect import CollectContext
from openhound.core.convert import ConvertContext
from openhound.core.preproc import PreProcContext

app = OpenHound("aws", source_kind="AWS", help="OpenGraph collector for AWS")


@app.collect()
def collect(ctx: CollectContext):
    """Register a Typer CLI command that collects AWS resources and stores them (filtered) on disk.

    Args:
        ctx (CollectContext): Returns DLT pipeline context.
    """
    from openhound_aws.source import source as aws_source

    return aws_source()


def _transforms_proxy(con, *args, **kwargs):
    """Late-bound transformer so preproc registration avoids import cycles."""
    from openhound_aws.transforms import transforms

    transforms(con, *args, **kwargs)


@app.preproc(transformer=_transforms_proxy)
def preproc(ctx: PreProcContext):
    """Register a Typer CLI command that preprocesses AWS resources and builds lookup data.

    Loads the raw tables required by the awshound engine into the lookup
    DuckDB; the registered transformer then runs the engine (policy
    evaluation + graph build) and writes the ``graph_nodes`` /
    ``graph_edges`` tables back into the collection directory for convert.

    Args:
        ctx (PreProcContext): Returns DLT pipeline context.
    """
    from openhound_aws.engine import settings

    settings.configure(
        raw_dir=ctx.pipeline.input_path,
        lookup_file=ctx.pipeline.output_file,
    )

    tables = [
        "accounts",
        "gaad",
        "organizations",
        "s3_buckets",
        "s3_bucket_policies",
        "s3_bucket_acls",
        "s3_bucket_public_access_blocks",
        "s3_bucket_ownership_controls",
        "s3_bucket_tags",
        "s3_objects",
        "s3_account_public_access_blocks",
        "kms_keys",
        "kms_key_policies",
        "kms_key_grants",
        "kms_key_tags",
        "kms_key_rotation_status",
        "lambda_functions",
        "ssm_parameters",
        "ssm_managed_instances",
        "ec2_instances",
        "eks",
        "eks_node_groups",
        "eks_cluster_access_entries",
        "eks_pod_identity_associations",
        "cloudformation_stacks",
        "cloudformation_stack_resources",
    ]
    return {table: table for table in tables}


@app.convert()
def convert(ctx: ConvertContext) -> Tuple[DltSource, dict]:
    """Register a Typer CLI command that converts AWS resources into OpenGraph nodes and edges.

    Streams the engine-precomputed ``graph_nodes`` / ``graph_edges`` tables
    (produced during preprocess) out through the OpenGraph egress.

    Args:
        ctx (ConvertContext): Returns DLT pipeline context.
    """
    from openhound_aws.source import graph_source

    extras: dict = {}

    return graph_source(), extras
