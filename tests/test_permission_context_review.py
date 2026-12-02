"""Offline review probe for distinct EKS access-entry call contexts."""

import logging

import dlt
from botocore.exceptions import ClientError
from test_permission_review import ACCOUNT, OTHER, loaded_auth

from openhound_aws.models import EKSCluster
from openhound_aws.resources.eks import eks_cluster_access_entries


def test_eks_failed_calls_keep_cluster_and_collected_account(tmp_path, caplog):
    principal = f"arn:aws:iam::{OTHER}:role/shared"
    observed_clusters = []

    class Client:
        def list_access_entries(self, **kwargs):
            return {"accessEntries": [principal]}

        def describe_access_entry(self, clusterName, principalArn):
            observed_clusters.append(clusterName)
            assert principalArn == principal
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}},
                "DescribeAccessEntry",
            )

        def list_associated_access_policies(self, **kwargs):
            return {"associatedAccessPolicies": []}

    auth = loaded_auth(tmp_path, lambda *a, **kw: Client())
    clusters = [
        EKSCluster(
            name=name,
            arn=f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{name}",
            accountId=ACCOUNT,
            region="us-east-1",
        )
        for name in ("review-alpha", "review-beta")
    ]
    with caplog.at_level(logging.INFO):
        rows = list(
            dlt.resource(clusters, name="review_access_clusters")
            | eks_cluster_access_entries(auth)
        )
        auth.log_summary()

    assert len(rows) == 2 and all(row.collection_partial for row in rows)
    assert set(observed_clusters) == {cluster.name for cluster in clusters}
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    entries = [
        line
        for line in summary.splitlines()
        if "operation=eks:DescribeAccessEntry" in line
    ]
    assert len(entries) == 2, summary
    assert all(f"account={ACCOUNT}" in line for line in entries), summary
    assert all(any(cluster.name in line for line in entries) for cluster in clusters), (
        summary
    )
    assert all("count=1" in line for line in entries), summary
