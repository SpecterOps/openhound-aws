from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import Account, EKSAccessEntry, EKSCluster, EKSNodeGroup, EKSPodIdentity
from .common import ReadErrors, resource_identity, safe_defer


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
        eks_client = collection_client(ctx, "eks")
        errors = ReadErrors(cluster_name, "eks")
        with errors.capture("cluster_details", operation="DescribeCluster") as _outcome:
            cluster = eks_client.describe_cluster(name=cluster_name)["cluster"]
            cluster["accountId"] = cluster["arn"].split(":")[4]
            cluster["region"] = cluster["arn"].split(":")[3]
        if _outcome.failed:
            return {
                "name": cluster_name,
                "accountId": ctx.account_id,
                "region": ctx.session.region_name,
                **errors.fields,
            }
        return cluster

    eks_client = collection_client(ctx, "eks")
    # ListClusters discovers identities; failures cannot identify unseen clusters.
    paginator = eks_client.get_paginator("list_clusters")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for cluster_name in collection_iter(
                lambda page=page: page.get("clusters", [])
            ):
                with collection_unit(
                    resource=resource_identifier(cluster_name, strings=True)
                ):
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
    if (cluster_data.get("accessConfig") or {}).get(
        "authenticationMode"
    ) == "CONFIG_MAP":
        return
    account_id = cluster.account_id
    if account_id is None:
        raise KeyError(account_id)
    ctx = auth[account_id]

    @safe_defer
    def _describe_access_entry(cluster_data, principal):
        eks_client = collection_client(ctx, "eks", region_name=cluster_data["region"])
        errors = ReadErrors(principal, "eks")
        detail = errors.read(
            "access_entry_details",
            lambda: eks_client.describe_access_entry(
                clusterName=cluster_data["name"], principalArn=principal
            ),
            operation="DescribeAccessEntry",
            project=lambda response: {**response["accessEntry"]},
            default={},
        )
        policies = []
        with errors.capture(
            "policies", operation="ListAssociatedAccessPolicies"
        ) as _outcome:
            policies = eks_client.list_associated_access_policies(
                clusterName=cluster_data["name"], principalArn=principal
            )["associatedAccessPolicies"]
        return {
            "principalArn": principal,
            "clusterName": cluster_data["name"],
            **detail,
            "accountId": cluster_data["accountId"],
            "region": cluster_data["region"],
            "policies": policies,
            **errors.fields,
        }

    eks_client = collection_client(ctx, "eks", region_name=cluster.region)
    # Inventory failure is scoped to this cluster; its row remains collected.
    # The resource wrapper skips denials for this cluster; other errors propagate.
    access_entries = eks_client.list_access_entries(clusterName=cluster.name)
    for principal in collection_iter(
        lambda access_entries=access_entries: access_entries["accessEntries"]
    ):
        with collection_unit(resource=resource_identifier(principal, strings=True)):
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
    account_id = cluster.account_id
    if account_id is None:
        raise KeyError(account_id)
    ctx = auth[account_id]

    @safe_defer(resource=lambda cluster_data, name: f"{cluster_data['name']}/{name}")
    def _describe_node_group(cluster_data, node_group_name):
        eks_client = collection_client(ctx, "eks", region_name=cluster_data["region"])
        # ListNodegroups has no ARN suffix; use the parent/name for diagnostics.
        errors = ReadErrors(f"{cluster_data['name']}/{node_group_name}", "eks")
        node_group = errors.read(
            "nodegroup_details",
            lambda: eks_client.describe_nodegroup(
                clusterName=cluster_data["name"], nodegroupName=node_group_name
            ),
            operation="DescribeNodegroup",
            project=lambda response: {**response["nodegroup"]},
            default={},
        )
        return {
            "nodegroupName": node_group_name,
            "clusterName": cluster_data["name"],
            **node_group,
            "accountId": cluster_data["accountId"],
            "region": cluster_data["region"],
            "clusterArn": cluster_data.get("arn"),
            **errors.fields,
        }

    eks_client = collection_client(ctx, "eks", region_name=cluster.region)
    # Inventory failure is scoped to this cluster, whose row remains collected.
    # The resource wrapper skips denied pages; other inventory errors propagate.
    paginator = eks_client.get_paginator("list_nodegroups")
    for page in collection_iter(
        lambda cluster=cluster, paginator=paginator: paginator.paginate(
            clusterName=cluster.name
        )
    ):
        with collection_unit(resource=resource_identifier(page)):
            for node_group_name in collection_iter(
                lambda page=page: page.get("nodegroups", [])
            ):
                with collection_unit(
                    resource=resource_identifier(node_group_name, strings=True)
                ):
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
    account_id = cluster.account_id
    if account_id is None:
        raise KeyError(account_id)
    ctx = auth[account_id]

    @safe_defer
    def _describe_pod_assoc(cluster_data, assoc):
        eks_client = collection_client(ctx, "eks", region_name=cluster_data["region"])
        errors = ReadErrors(
            assoc.get("associationArn") or assoc["associationId"], "eks"
        )
        association = dict(assoc)
        with errors.capture(
            "association_details",
            operation="DescribePodIdentityAssociation",
            absence_codes=(),
        ) as _outcome:
            association.update(
                eks_client.describe_pod_identity_association(
                    clusterName=cluster_data["name"],
                    associationId=assoc["associationId"],
                )["association"]
            )
        return {
            **association,
            "clusterName": cluster_data["name"],
            "clusterArn": cluster_data.get("arn"),
            "accountId": cluster_data["accountId"],
            "region": cluster_data["region"],
            **errors.fields,
        }

    eks_client = collection_client(ctx, "eks", region_name=cluster.region)
    # Inventory failure is scoped to this cluster, whose row remains collected.
    # The resource wrapper skips denials; other inventory errors propagate.
    pod_associations = eks_client.list_pod_identity_associations(
        clusterName=cluster.name
    )
    for assoc in collection_iter(
        lambda pod_associations=pod_associations: pod_associations["associations"]
    ):
        with collection_unit(resource=resource_identifier(assoc)):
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
