from openhound.core.app import OpenHound
from openhound.core.convert import ConvertContext
from openhound.core.collect import CollectContext
from openhound.core.preproc import PreProcContext
from openhound_aws.lookup import AWSLookup
from openhound_aws.transforms import transforms
from dlt.extract.source import DltSource
from typing import Tuple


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
        "policy_attachments": "policy_attachments",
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


# @convert.command()
# def eks(output_path: OutputPath = Path("./graph")):
#     from openhound.sources.kubernetes.collect import kubernetes_eks_opengraph
#     from openhound.sources.kubernetes.lookup import KubernetesLookup

#     contexts, active = config.list_kube_config_contexts()
#     cluster_name = active["context"]["cluster"]

#     client = duckdb.connect("lookup.duckdb", read_only=True)
#     lookup = KubernetesLookup(client)

#     pipeline = dlt.pipeline(
#         pipeline_name="k8s_opengraph_eks_convert",
#         destination=opengraph_file(output_path=str(output_path)),
#         progress="enlighten",
#     )

#     pipeline.run(kubernetes_eks_opengraph(cluster=cluster_name, lookup=lookup))
