"""Offline review probe for distinct EKS access-entry call contexts."""

import logging

import dlt
import pytest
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


@pytest.mark.parametrize("service", ["eks", "ssm", "cloudformation"])
def test_related_resource_summary_keeps_distinct_safe_parents(service, caplog):
    from openhound_aws.collection_errors import (
        CollectionFailures,
        CollectionScope,
        bind_scope,
        record_failure,
    )

    failures = CollectionFailures()
    principal = f"arn:aws:iam::{OTHER}:role/shared"
    parents = [
        f"arn:aws:{service}:us-east-1:{ACCOUNT}:resource/{name}"
        for name in ("alpha", "beta")
    ]
    with caplog.at_level(logging.INFO):
        for parent in parents:
            with bind_scope(
                CollectionScope(
                    failures=failures,
                    service=service,
                    account=ACCOUNT,
                    region="us-east-1",
                    resource=parent,
                )
            ):
                record_failure(
                    RuntimeError("private provider response"),
                    operation="ReadRelatedResource",
                    resource=principal,
                )
        failures.log_summary()
    calls = failures.calls
    assert len(calls) == 2
    assert {key[4] for key in calls} == {
        f"{parent} -> {principal}" for parent in parents
    }
    assert all(
        key[:4]
        == (f"{service}:ReadRelatedResource", "RuntimeError", ACCOUNT, "us-east-1")
        and count == 1
        for key, count in calls.items()
    )
    assert "private provider response" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize("unsafe_part", ["parent", "related"])
def test_related_resource_context_sanitizes_each_identifier(unsafe_part, caplog):
    from openhound_aws.collection_errors import (
        CollectionFailures,
        CollectionScope,
        bind_scope,
        record_failure,
    )

    parent = f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/alpha"
    related = f"arn:aws:iam::{OTHER}:role/shared"
    unsafe = "unsafe\nprivate credential value"
    failures = CollectionFailures()
    with (
        caplog.at_level(logging.INFO),
        bind_scope(
            CollectionScope(
                failures=failures,
                service="eks",
                account=ACCOUNT,
                region="us-east-1",
                resource=unsafe if unsafe_part == "parent" else parent,
            )
        ),
    ):
        record_failure(
            RuntimeError("private provider response"),
            operation="DescribeAccessEntry",
            resource=unsafe if unsafe_part == "related" else related,
        )
    key, count = next(iter(failures.calls.items()))
    assert key[4] == (related if unsafe_part == "parent" else f"{parent} -> unknown")
    assert key[2:4] == (ACCOUNT, "us-east-1")
    assert count == 1
    assert "private credential value" not in caplog.text
    assert "private provider response" not in caplog.text
