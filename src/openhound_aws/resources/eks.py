from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import Account, EKSAccessEntry, EKSCluster, EKSNodeGroup, EKSPodIdentity
from .common import resource_identity, safe_defer


@app.transformer(name="eks", columns=EKSCluster, parallelized=True)
def eks(account: Account, auth: AWSAuth):
    """DLT resource, fetches EKS clusters via ListClusters/DescribeCluster.
    ctx = auth[_account_id(account)]

    Yields:
        (EKSCluster): EKS cluster records enriched with account and region.
    """

    ctx = auth[account.account_id]

    @safe_defer
    def _get_cluster(cluster_name):
        eks_client = ctx.session.client("eks", region_name=ctx.region_name)
        cluster = eks_client.describe_cluster(name=cluster_name)["cluster"]
        cluster["accountId"] = cluster["arn"].split(":")[4]
        cluster["region"] = cluster["arn"].split(":")[3]
        return cluster

    eks_client = ctx.session.client("eks", region_name=ctx.region_name)
    paginator = eks_client.get_paginator("list_clusters")
    for page in paginator.paginate():
        for cluster_name in page.get("clusters", []):
            yield _get_cluster(cluster_name)


@app.transformer(
    name="eks_cluster_access_entries", columns=EKSAccessEntry, parallelized=True
)
def eks_cluster_access_entries(cluster: EKSCluster, auth: AWSAuth):
    """DLT transformer, fetches EKS access entries for a cluster.

    Args:
        cluster (EKSCluster): EKS cluster record from the eks resource.
    Yields:
        (EKSAccessEntry): Access entries and associated policies.
    """
    cluster_data = cluster.model_dump(by_alias=True)

    # CONFIG_MAP based authentication is not supported yet.
    if cluster_data["accessConfig"]["authenticationMode"] == "CONFIG_MAP":
        return
    ctx = auth[cluster.account_id]

    @safe_defer
    def _describe_access_entry(cluster_data, principal):
        eks_client = ctx.session.client("eks", region_name=cluster_data["region"])
        detail = eks_client.describe_access_entry(
            clusterName=cluster_data["name"],
            principalArn=principal,
        )
        associated = eks_client.list_associated_access_policies(
            clusterName=cluster_data["name"],
            principalArn=principal,
        )
        return {
            **detail["accessEntry"],
            "accountId": cluster_data["accountId"],
            "region": cluster_data["region"],
            "policies": associated["associatedAccessPolicies"],
        }

    eks_client = ctx.session.client("eks", region_name=cluster.region)
    access_entries = eks_client.list_access_entries(clusterName=cluster.name)
    for principal in access_entries["accessEntries"]:
        yield _describe_access_entry(cluster_data, principal)


@app.transformer(name="eks_node_groups", columns=EKSNodeGroup, parallelized=True)
def eks_node_groups(cluster: EKSCluster, auth: AWSAuth):
    """DLT transformer, fetches EKS managed node groups for a cluster.

    Args:
        cluster (EKSCluster): EKS cluster record from the eks resource.
    Yields:
        (EKSNodeGroup): Node group records enriched with account, region, and cluster ARN.
    """
    cluster_data = cluster.model_dump(by_alias=True)
    ctx = auth[cluster.account_id]

    @safe_defer
    def _describe_node_group(cluster_data, node_group_name):
        eks_client = ctx.session.client("eks", region_name=cluster_data["region"])
        detail = eks_client.describe_nodegroup(
            clusterName=cluster_data["name"],
            nodegroupName=node_group_name,
        )
        node_group = detail["nodegroup"]
        node_group["accountId"] = cluster_data["accountId"]
        node_group["region"] = cluster_data["region"]
        node_group["clusterArn"] = cluster_data.get("arn")
        return node_group

    eks_client = ctx.session.client("eks", region_name=cluster.region)
    paginator = eks_client.get_paginator("list_nodegroups")
    for page in paginator.paginate(clusterName=cluster.name):
        for node_group_name in page.get("nodegroups", []):
            yield _describe_node_group(cluster_data, node_group_name)


@app.transformer(
    name="eks_pod_identity_associations", columns=EKSPodIdentity, parallelized=True
)
def eks_pod_identity_associations(cluster: EKSCluster, auth: AWSAuth):
    """DLT transformer, fetches EKS pod identity associations for a cluster.

    Args:
        cluster (EKSCluster): EKS cluster record from the eks resource.
    Yields:
        (EKSPodIdentity): Pod identity association records.
    """
    cluster_data = cluster.model_dump(by_alias=True)
    ctx = auth[cluster.account_id]

    @safe_defer
    def _describe_pod_assoc(cluster_data, assoc):
        eks_client = ctx.session.client("eks", region_name=cluster_data["region"])
        detail = eks_client.describe_pod_identity_association(
            clusterName=cluster_data["name"],
            associationId=assoc["associationId"],
        )
        association = detail["association"]
        association["clusterName"] = cluster_data["name"]
        association["clusterArn"] = cluster_data["arn"]
        return association

    eks_client = ctx.session.client("eks", region_name=cluster.region)
    pod_associations = eks_client.list_pod_identity_associations(
        clusterName=cluster.name
    )
    for assoc in pod_associations["associations"]:
        yield _describe_pod_assoc(cluster_data, assoc)


def all_resources(accounts_resource: DltResource, auth: AWSAuth):
    clusters_resource = accounts_resource | eks(auth)
    return (
        clusters_resource,
        clusters_resource | eks_cluster_access_entries(auth),
        clusters_resource | eks_node_groups(auth),
        clusters_resource | eks_pod_identity_associations(auth),
        clusters_resource | resource_identity(resource_type=EKSCluster.resource_type),
    )
