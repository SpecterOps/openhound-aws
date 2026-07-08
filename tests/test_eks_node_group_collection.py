import os
from typing import Any


os.environ.setdefault("RUNTIME__LOG_PATH", "/tmp/openhound-test-logs")

from openhound_aws import source
from openhound_aws.source import SourceContext


ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
CLUSTER_NAME = "prod-cluster"
CLUSTER_ARN = f"arn:aws:eks:{REGION}:{ACCOUNT_ID}:cluster/{CLUSTER_NAME}"


class FakePaginator:
    def __init__(self, client: "FakeEKSClient") -> None:
        self.client = client

    def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.client.calls.append(("list_nodegroups", kwargs))
        assert kwargs == {"clusterName": CLUSTER_NAME}
        return [{"nodegroups": ["blue-workers", "green-workers"]}]


class FakeEKSClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get_paginator(self, operation: str) -> FakePaginator:
        assert operation == "list_nodegroups"
        return FakePaginator(self)

    def describe_nodegroup(
        self, *, clusterName: str, nodegroupName: str
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "describe_nodegroup",
                {"clusterName": clusterName, "nodegroupName": nodegroupName},
            )
        )
        return {
            "nodegroup": {
                "nodegroupName": nodegroupName,
                "nodegroupArn": (
                    f"arn:aws:eks:{REGION}:{ACCOUNT_ID}:"
                    f"nodegroup/{CLUSTER_NAME}/{nodegroupName}/abc123"
                ),
                "clusterName": clusterName,
                "nodeRole": f"arn:aws:iam::{ACCOUNT_ID}:role/eks-node-role",
                "status": "ACTIVE",
                "amiType": "AL2_x86_64",
                "capacityType": "ON_DEMAND",
                "instanceTypes": ["m5.large"],
                "scalingConfig": {
                    "minSize": 1,
                    "maxSize": 3,
                    "desiredSize": 2,
                },
                "tags": {"env": "prod"},
            }
        }


class FakeSession:
    def __init__(self, client: FakeEKSClient) -> None:
        self.client_obj = client

    def client(
        self,
        service_name: str,
        region_name: str | None = None,
        endpoint_url: str | None = None,
    ) -> FakeEKSClient:
        assert service_name == "eks"
        assert region_name == REGION
        assert endpoint_url is None
        return self.client_obj


def test_eks_node_groups_collects_and_enriches_node_groups(monkeypatch) -> None:
    eks_client = FakeEKSClient()
    ctx = SourceContext(
        account_id=ACCOUNT_ID,
        endpoint_url=None,
        region_name=REGION,
        session=FakeSession(eks_client),
    )
    cluster = {
        "name": CLUSTER_NAME,
        "arn": CLUSTER_ARN,
        "accountId": ACCOUNT_ID,
        "region": REGION,
    }
    monkeypatch.setattr(source.dlt, "defer", lambda fn: fn)

    parent = source.dlt.resource([cluster], name="test_eks_clusters")
    records = list(source.eks_node_groups(ctx).pipe_data_from(parent))

    assert len(records) == 2
    assert records[0]["accountId"] == ACCOUNT_ID
    assert records[0]["region"] == REGION
    assert records[0]["clusterArn"] == CLUSTER_ARN
    assert records[0]["clusterName"] == CLUSTER_NAME
    assert records[0]["nodegroupName"] == "blue-workers"
    assert records[1]["nodegroupName"] == "green-workers"
    assert eks_client.calls == [
        ("list_nodegroups", {"clusterName": CLUSTER_NAME}),
        (
            "describe_nodegroup",
            {"clusterName": CLUSTER_NAME, "nodegroupName": "blue-workers"},
        ),
        (
            "describe_nodegroup",
            {"clusterName": CLUSTER_NAME, "nodegroupName": "green-workers"},
        ),
    ]
