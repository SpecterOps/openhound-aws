import os
from typing import Any

import pytest
from pydantic import ValidationError


os.environ.setdefault("RUNTIME__LOG_PATH", "/tmp/openhound-test-logs")

from openhound_aws.graph import PropertyMatch, account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models.eks import EKSNodeGroup


ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
CLUSTER_NAME = "prod-cluster"
CLUSTER_ARN = f"arn:aws:eks:{REGION}:{ACCOUNT_ID}:cluster/{CLUSTER_NAME}"
NODE_GROUP_NAME = "blue-workers"
NODE_GROUP_ARN = (
    f"arn:aws:eks:{REGION}:{ACCOUNT_ID}:"
    f"nodegroup/{CLUSTER_NAME}/{NODE_GROUP_NAME}/abc123"
)
NODE_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/eks-node-role"


def _payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "nodegroupName": NODE_GROUP_NAME,
        "nodegroupArn": NODE_GROUP_ARN,
        "clusterName": CLUSTER_NAME,
        "clusterArn": CLUSTER_ARN,
        "nodeRole": NODE_ROLE_ARN,
        "status": "ACTIVE",
        "amiType": "AL2_x86_64",
        "capacityType": "ON_DEMAND",
        "instanceTypes": ["m5.large", "m5.xlarge"],
        "scalingConfig": {
            "minSize": 2,
            "maxSize": 10,
            "desiredSize": 4,
        },
        "tags": {"env": "prod", "team": "platform"},
        "accountId": ACCOUNT_ID,
        "region": REGION,
    }
    payload.update(overrides)
    return payload


def _node_group(**overrides: Any) -> EKSNodeGroup:
    return EKSNodeGroup.model_validate(_payload(**overrides))


def test_eks_node_group_node_has_required_properties() -> None:
    node_group = _node_group()

    node = node_group.as_node

    assert node.kinds == [nk.EKS_NODE_GROUP]
    assert node.properties.name == NODE_GROUP_NAME
    assert node.properties.displayname == NODE_GROUP_NAME
    assert node.properties.aws_account_id == ACCOUNT_ID
    assert node.properties.aws_region == REGION
    assert node.properties.environmentid == account_node_id(ACCOUNT_ID)
    assert node.properties.arn == NODE_GROUP_ARN
    assert node.properties.cluster_name == CLUSTER_NAME
    assert node.properties.cluster_arn == CLUSTER_ARN
    assert node.properties.node_role == NODE_ROLE_ARN
    assert node.properties.status == "ACTIVE"
    assert node.properties.ami_type == "AL2_x86_64"
    assert node.properties.capacity_type == "ON_DEMAND"
    assert node.properties.instance_types == ["m5.large", "m5.xlarge"]
    assert node.properties.min_size == 2
    assert node.properties.max_size == 10
    assert node.properties.desired_size == 4
    assert node.properties.tags == {"env": "prod", "team": "platform"}


def test_eks_node_group_edges_include_contains_cluster_and_role() -> None:
    node_group = _node_group()

    edges = list(node_group.edges)
    edges_by_kind = {edge.kind: edge for edge in edges}

    contains = edges_by_kind[ek.CONTAINS]
    assert contains.start.kind == nk.ACCOUNT
    assert contains.start.property_matchers == [
        PropertyMatch(key="account_id", value=ACCOUNT_ID)
    ]
    assert contains.end.value == node_group.as_node.id

    cluster_edge = edges_by_kind[ek.CLUSTER_HAS_NODE_GROUP]
    assert cluster_edge.start.kind == nk.EKS_CLUSTER
    assert cluster_edge.start.property_matchers == [
        PropertyMatch(key="arn", value=CLUSTER_ARN)
    ]
    assert cluster_edge.end.value == node_group.as_node.id

    role_edge = edges_by_kind[ek.NODE_GROUP_HAS_ROLE]
    assert role_edge.start.value == node_group.as_node.id
    assert role_edge.end.kind == nk.ROLE
    assert role_edge.end.property_matchers == [
        PropertyMatch(key="arn", value=NODE_ROLE_ARN)
    ]


def test_missing_cluster_arn_suppresses_only_cluster_edge() -> None:
    node_group = _node_group(clusterArn=None)

    edge_kinds = {edge.kind for edge in node_group.edges}

    assert ek.CONTAINS in edge_kinds
    assert ek.CLUSTER_HAS_NODE_GROUP not in edge_kinds
    assert ek.NODE_GROUP_HAS_ROLE in edge_kinds


def test_missing_node_role_suppresses_only_role_edge() -> None:
    node_group = _node_group(nodeRole="")

    edge_kinds = {edge.kind for edge in node_group.edges}

    assert ek.CONTAINS in edge_kinds
    assert ek.CLUSTER_HAS_NODE_GROUP in edge_kinds
    assert ek.NODE_GROUP_HAS_ROLE not in edge_kinds


def test_missing_nodegroup_arn_fails_validation() -> None:
    payload = _payload()
    del payload["nodegroupArn"]

    with pytest.raises(ValidationError):
        EKSNodeGroup.model_validate(payload)
