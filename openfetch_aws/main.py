from openfetch.core.app import OpenFetch
from openfetch.core.convert import ConvertContext
from openfetch.core.collect import CollectContext
from openfetch.core.preproc import PreProcContext
from openfetch_aws.lookup import AWSLookup
from openfetch_aws.transforms import transforms
from dlt.extract.source import DltSource
from typing import Tuple

RESOURCES_LOOKUP = [
    "resources",
    "users",
    "groups",
    "roles",
    "policies",
    "policy_attachments",
]


app = OpenFetch("aws", help="OpenGraph collector for AWS")


@app.collect()
def collect(ctx: CollectContext):
    """Register a Typer CLI command that collects AWS resources and stores them (filtered) on disk.

    Args:
        ctx (CollectContext): Returns DLT pipeline context.
    """
    from openfetch_aws.source import source as aws_source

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
    from openfetch_aws.source import source as aws_source

    extras = {}

    return aws_source(), extras


@app.icons(color="#EE7D0C")
def icons():
    return {
        "AWSUser": "user",
        "AWSGroup": "user-group",
        "AWSRole": "id-badge",
        "AWSInlinePolicy": "file-contract",
        "AWSPolicy": "file-contract",
        "AWSResource": "cubes",
        "UserGroupMembership": "link",
        "EKSPodIdentity": "cloud",
        "PolicyAttachment": "link",
    }


# @convert.command()
# def eks(output_path: OutputPath = Path("./graph")):
#     from openfetch.sources.kubernetes.collect import kubernetes_eks_opengraph
#     from openfetch.sources.kubernetes.lookup import KubernetesLookup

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
