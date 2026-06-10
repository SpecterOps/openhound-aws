"""EKS data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

import boto3

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import EKSData

logger = logging.getLogger(__name__)


class EKSCollector(BaseCollector):
    """Fetch or load EKS cluster, node group, access entry, and Pod Identity data."""

    _service_name = "eks"
    _supported_edge_categories = ["structural", "eks"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> EKSData:
        """Fetch EKS data from AWS using boto3.

        Enumerates clusters, node groups, access entries, and Pod Identity
        associations across all enabled regions.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.

        Returns:
            EKSData with clusters, node groups, access entries, and Pod Identity data.
        """
        session_kwargs: dict[str, str] = {}
        if profile_name:
            session_kwargs["profile_name"] = profile_name
        if access_key_id:
            session_kwargs["aws_access_key_id"] = access_key_id
        if secret_access_key:
            session_kwargs["aws_secret_access_key"] = secret_access_key
        if session_token:
            session_kwargs["aws_session_token"] = session_token

        session = boto3.Session(**session_kwargs)
        default_region = session.region_name or "us-east-1"

        sts = session.client("sts")
        caller = sts.get_caller_identity()
        account_id = caller["Account"]

        logger.info(
            "Fetching EKS data for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        ec2_client = session.client("ec2", region_name=default_region)
        regions_response = ec2_client.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )
        region_names = [r["RegionName"] for r in regions_response.get("Regions", [])]

        all_clusters: list[dict[str, Any]] = []
        all_node_groups: list[dict[str, Any]] = []
        all_access_entries: list[dict[str, Any]] = []
        all_pod_identity_assocs: list[dict[str, Any]] = []

        for region in region_names:
            try:
                eks_client = session.client("eks", region_name=region)
                cluster_names = self._list_clusters(eks_client)

                for cluster_name in cluster_names:
                    cluster = self._describe_cluster(eks_client, cluster_name, region)
                    if cluster:
                        all_clusters.append(cluster)

                    node_groups = self._list_and_describe_node_groups(
                        eks_client, cluster_name, region,
                    )
                    all_node_groups.extend(node_groups)

                    access_entries = self._list_and_describe_access_entries(
                        eks_client, cluster_name,
                    )
                    all_access_entries.extend(access_entries)

                    pod_identity_assocs = self._list_pod_identity_associations(
                        eks_client, cluster_name,
                    )
                    all_pod_identity_assocs.extend(pod_identity_assocs)
            except Exception:
                logger.warning(
                    "Failed to fetch EKS data in %s for account %s — skipping region",
                    region, account_id,
                )

        logger.info(
            "Fetched %d clusters, %d node groups, %d access entries, "
            "%d pod identity associations across %d regions for account %s",
            len(all_clusters), len(all_node_groups), len(all_access_entries),
            len(all_pod_identity_assocs), len(region_names), account_id,
        )

        return EKSData(
            AccountId=account_id,
            Clusters=all_clusters,
            NodeGroups=all_node_groups,
            AccessEntries=all_access_entries,
            PodIdentityAssociations=all_pod_identity_assocs,
        )

    @staticmethod
    def _list_clusters(eks_client: Any) -> list[str]:
        """Paginate list_clusters and return cluster names."""
        names: list[str] = []
        paginator = eks_client.get_paginator("list_clusters")
        for page in paginator.paginate():
            names.extend(page.get("clusters", []))
        return names

    @staticmethod
    def _describe_cluster(
        eks_client: Any, cluster_name: str, region: str,
    ) -> dict[str, Any] | None:
        """Describe a single cluster, returning its data dict or None."""
        try:
            resp = eks_client.describe_cluster(name=cluster_name)
            cluster = resp.get("cluster", {})
            cluster["Region"] = region
            # Stringify datetime fields
            if "createdAt" in cluster:
                cluster["createdAt"] = str(cluster["createdAt"])
            return cluster
        except Exception:
            logger.warning("Failed to describe EKS cluster %s", cluster_name)
            return None

    @staticmethod
    def _list_and_describe_node_groups(
        eks_client: Any, cluster_name: str, region: str,
    ) -> list[dict[str, Any]]:
        """List and describe all node groups for a cluster."""
        node_groups: list[dict[str, Any]] = []
        try:
            paginator = eks_client.get_paginator("list_nodegroups")
            for page in paginator.paginate(clusterName=cluster_name):
                for ng_name in page.get("nodegroups", []):
                    try:
                        resp = eks_client.describe_nodegroup(
                            clusterName=cluster_name, nodegroupName=ng_name,
                        )
                        ng = resp.get("nodegroup", {})
                        ng["Region"] = region
                        if "createdAt" in ng:
                            ng["createdAt"] = str(ng["createdAt"])
                        if "modifiedAt" in ng:
                            ng["modifiedAt"] = str(ng["modifiedAt"])
                        node_groups.append(ng)
                    except Exception:
                        logger.warning(
                            "Failed to describe nodegroup %s/%s", cluster_name, ng_name,
                        )
        except Exception:
            logger.warning("Failed to list nodegroups for cluster %s", cluster_name)
        return node_groups

    @staticmethod
    def _list_and_describe_access_entries(
        eks_client: Any, cluster_name: str,
    ) -> list[dict[str, Any]]:
        """List and describe all access entries for a cluster."""
        entries: list[dict[str, Any]] = []
        try:
            paginator = eks_client.get_paginator("list_access_entries")
            for page in paginator.paginate(clusterName=cluster_name):
                for principal_arn in page.get("accessEntries", []):
                    try:
                        resp = eks_client.describe_access_entry(
                            clusterName=cluster_name, principalArn=principal_arn,
                        )
                        entry = resp.get("accessEntry", {})
                        if "createdAt" in entry:
                            entry["createdAt"] = str(entry["createdAt"])
                        if "modifiedAt" in entry:
                            entry["modifiedAt"] = str(entry["modifiedAt"])

                        # Enrich with associated access policies
                        try:
                            policies_resp = eks_client.list_associated_access_policies(
                                clusterName=cluster_name, principalArn=principal_arn,
                            )
                            entry["accessPolicies"] = policies_resp.get("associatedAccessPolicies", [])
                        except Exception:
                            entry["accessPolicies"] = []

                        entries.append(entry)
                    except Exception:
                        logger.warning(
                            "Failed to describe access entry %s/%s",
                            cluster_name, principal_arn,
                        )
        except Exception:
            logger.warning("Failed to list access entries for cluster %s", cluster_name)
        return entries

    @staticmethod
    def _list_pod_identity_associations(
        eks_client: Any, cluster_name: str,
    ) -> list[dict[str, Any]]:
        """List and describe Pod Identity associations for a cluster."""
        assocs: list[dict[str, Any]] = []
        try:
            paginator = eks_client.get_paginator("list_pod_identity_associations")
            for page in paginator.paginate(clusterName=cluster_name):
                for summary in page.get("associations", []):
                    assoc_id = summary.get("associationId", "")
                    if not assoc_id:
                        continue
                    try:
                        resp = eks_client.describe_pod_identity_association(
                            clusterName=cluster_name, associationId=assoc_id,
                        )
                        assoc = resp.get("association", {})
                        if "createdAt" in assoc:
                            assoc["createdAt"] = str(assoc["createdAt"])
                        if "modifiedAt" in assoc:
                            assoc["modifiedAt"] = str(assoc["modifiedAt"])
                        assocs.append(assoc)
                    except Exception:
                        logger.warning(
                            "Failed to describe pod identity association %s/%s",
                            cluster_name, assoc_id,
                        )
        except Exception:
            # Pod Identity may not be available in all regions/clusters
            pass
        return assocs
