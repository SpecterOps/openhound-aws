from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar, Optional

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    ConditionalEdgePath,
    Edge,
    EdgePath,
    NodeProperties,
    PropertyMatch,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app

AWS_EKS_ACCESS_POLICY_GROUPS = {
    "AmazonEKSClusterAdminPolicy": ["system:masters", "system:authenticated"],
    "AmazonEKSServicePolicy": ["eks:service-operations", "system:authenticated"],
    "AmazonEKSPrometheusPolicy": ["system:monitoring", "system:authenticated"],
    "AmazonEKSClusterInsightsPolicy": ["system:monitoring"],
    "AmazonEKSAdminPolicy": ["system:authenticated"],
    "AmazonEKSAdminViewPolicy": ["system:authenticated"],
    "AmazonEKSEditPolicy": ["system:authenticated"],
    "AmazonEKSViewPolicy": ["system:authenticated"],
}


@dataclass
class EKSClusterProperties(NodeProperties):
    """Properties for the EKS cluster node.

    Attributes:
        version: Kubernetes version running on the EKS cluster.
        status: Current EKS cluster status.
        endpoint: Kubernetes API server endpoint.
        role_arn: IAM role ARN used by the EKS control plane.
    """

    version: Optional[str] = None
    status: Optional[str] = None
    endpoint: Optional[str] = None
    role_arn: Optional[str] = None


@app.asset(
    description="AWS EKS cluster asset, returns a node representing an EKS cluster.",
    node=NodeDef(
        kind=nk.EKS_CLUSTER,
        properties=EKSClusterProperties,
        description="AWS EKS cluster node",
        icon="kubernetes",
        color="#7DD3FC",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.EKS_CLUSTER,
            kind=ek.CONTAINS,
            description="AWS account contains EKS cluster",
        ),
        EdgeDef(
            start=nk.K8S_CLUSTER,
            end=nk.EKS_CLUSTER,
            kind=ek.K8S_MANAGED_BY,
            description="Kubernetes cluster is managed by AWS EKS cluster",
        ),
    ],
)
class EKSCluster(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str = Field(alias="name")
    arn: str = Field(alias="arn")
    status: Optional[str] = Field(alias="status", default=None)
    version: Optional[str] = Field(alias="version", default=None)
    created_at: Optional[datetime] = Field(alias="createdAt", default=None)
    endpoint: Optional[str] = Field(alias="endpoint", default=None)
    role_arn: Optional[str] = Field(alias="roleArn", default=None)
    account_id: Optional[str] = Field(alias="accountId", default=None)
    region: Optional[str] = Field(alias="region", default=None)

    @property
    def as_node(self) -> AWSNode:
        properties = EKSClusterProperties(
            name=self.name,
            displayname=self.name,
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            version=self.version,
            status=self.status,
            endpoint=self.endpoint,
            role_arn=self.role_arn,
            environmentid=account_node_id(self.account_id),
            created_at=self.created_at.isoformat() if self.created_at else None,
        )
        return AWSNode(kinds=[nk.EKS_CLUSTER], properties=properties)

    @property
    def _managed_by(self) -> Iterator[Edge]:
        start = ConditionalEdgePath(
            kind=nk.K8S_CLUSTER,
            property_matchers=[PropertyMatch(key="name", value=self.name.upper())],
        )
        end = EdgePath(value=self.as_node.id, match_by="id")
        yield Edge(start=start, end=end, kind=ek.K8S_MANAGED_BY)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._managed_by


@dataclass
class EKSNodeGroupProperties(NodeProperties):
    """Properties for an EKS managed node group."""

    cluster_name: Optional[str] = None
    cluster_arn: Optional[str] = None
    node_role: Optional[str] = None
    status: Optional[str] = None
    ami_type: Optional[str] = None
    capacity_type: Optional[str] = None
    instance_types: Optional[list[str]] = None
    min_size: Optional[int] = None
    max_size: Optional[int] = None
    desired_size: Optional[int] = None
    tags: Optional[dict[str, str]] = None
    modified_at: Optional[str] = None


@app.asset(
    description="AWS EKS managed node group asset, returns a node representing an EKS node group.",
    node=NodeDef(
        kind=nk.EKS_NODE_GROUP,
        properties=EKSNodeGroupProperties,
        description="AWS EKS managed node group node",
        icon="cubes",
        color="#7DD3FC",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.EKS_NODE_GROUP,
            kind=ek.CONTAINS,
            description="AWS account contains EKS managed node group",
        ),
        EdgeDef(
            start=nk.EKS_CLUSTER,
            end=nk.EKS_NODE_GROUP,
            kind=ek.CLUSTER_HAS_NODE_GROUP,
            description="EKS cluster has managed node group",
        ),
        EdgeDef(
            start=nk.EKS_NODE_GROUP,
            end=nk.ROLE,
            kind=ek.NODE_GROUP_HAS_ROLE,
            description="EKS managed node group uses IAM node role",
        ),
    ],
)
class EKSNodeGroup(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    nodegroup_name: str = Field(alias="nodegroupName")
    arn: str = Field(alias="nodegroupArn")
    cluster_name: Optional[str] = Field(alias="clusterName", default=None)
    cluster_arn: Optional[str] = Field(alias="clusterArn", default=None)
    node_role: Optional[str] = Field(alias="nodeRole", default=None)
    status: Optional[str] = Field(alias="status", default=None)
    ami_type: Optional[str] = Field(alias="amiType", default=None)
    capacity_type: Optional[str] = Field(alias="capacityType", default=None)
    instance_types: list[str] = Field(alias="instanceTypes", default_factory=list)
    scaling_config: dict[str, int] = Field(
        alias="scalingConfig", default_factory=dict
    )
    tags: dict[str, str] = Field(alias="tags", default_factory=dict)
    created_at: Optional[datetime] = Field(alias="createdAt", default=None)
    modified_at: Optional[datetime] = Field(alias="modifiedAt", default=None)
    account_id: Optional[str] = Field(alias="accountId", default=None)
    region: Optional[str] = Field(alias="region", default=None)

    @property
    def as_node(self) -> AWSNode:
        properties = EKSNodeGroupProperties(
            name=self.nodegroup_name,
            displayname=self.nodegroup_name,
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=self.created_at.isoformat() if self.created_at else None,
            cluster_name=self.cluster_name,
            cluster_arn=self.cluster_arn,
            node_role=self.node_role,
            status=self.status,
            ami_type=self.ami_type,
            capacity_type=self.capacity_type,
            instance_types=self.instance_types,
            min_size=self.scaling_config.get("minSize"),
            max_size=self.scaling_config.get("maxSize"),
            desired_size=self.scaling_config.get("desiredSize"),
            tags=self.tags,
            modified_at=self.modified_at.isoformat() if self.modified_at else None,
        )
        return AWSNode(kinds=[nk.EKS_NODE_GROUP], properties=properties)

    @property
    def _cluster_has_node_group(self) -> Iterator[Edge]:
        if not self.cluster_arn:
            return

        yield Edge(
            kind=ek.CLUSTER_HAS_NODE_GROUP,
            start=ConditionalEdgePath(
                kind=nk.EKS_CLUSTER,
                property_matchers=[
                    PropertyMatch(key="arn", value=self.cluster_arn)
                ],
            ),
            end=EdgePath(value=self.as_node.id, match_by="id"),
        )

    @property
    def _node_group_has_role(self) -> Iterator[Edge]:
        if not self.node_role:
            return

        yield Edge(
            kind=ek.NODE_GROUP_HAS_ROLE,
            start=EdgePath(value=self.as_node.id, match_by="id"),
            end=ConditionalEdgePath(
                kind=nk.ROLE,
                property_matchers=[
                    PropertyMatch(key="arn", value=self.node_role)
                ],
            ),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._cluster_has_node_group
        yield from self._node_group_has_role


class AccessScope(BaseModel):
    type: str
    namespaces: list[str]


class AccessPolicy(BaseModel):
    policy_arn: str = Field(alias="policyArn")
    access_scope: AccessScope = Field(alias="accessScope")


@app.asset(
    description="AWS EKS access entry asset, returns edges from IAM principals to Kubernetes groups granted by EKS access policies.",
    edges=[
        EdgeDef(
            start=nk.USER,
            end=nk.K8S_GROUP,
            kind=ek.K8S_MEMBER_OF,
            description="IAM user is mapped to Kubernetes group by EKS access policy",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.K8S_GROUP,
            kind=ek.K8S_MEMBER_OF,
            description="IAM role is mapped to Kubernetes group by EKS access policy",
        ),
        EdgeDef(
            start=nk.GROUP,
            end=nk.K8S_GROUP,
            kind=ek.K8S_MEMBER_OF,
            description="IAM group is mapped to Kubernetes group by EKS access policy",
        ),
    ],
)
class EKSAccessEntry(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    cluster_name: str = Field(alias="clusterName")
    principal_arn: str = Field(alias="principalArn")
    access_entry_arn: str = Field(alias="accessEntryArn")
    kubernetes_groups: list[str] = Field(alias="kubernetesGroups")
    account_id: str = Field(alias="accountId")
    policies: list[AccessPolicy]
    region: str
    username: str

    _ENTITY_NODE_TYPES: ClassVar[dict[str, str]] = {
        "user": nk.USER,
        "role": nk.ROLE,
        "group": nk.GROUP,
    }

    @property
    def entity_type(self):
        parts = self.principal_arn.split(":", 5)
        resource = parts[5]
        prefix = resource.split("/", 1)[0]
        return prefix

    @property
    def principal_path(self) -> ConditionalEdgePath:
        node_type = self._ENTITY_NODE_TYPES[self.entity_type]
        return ConditionalEdgePath(
            kind=node_type,
            property_matchers=[PropertyMatch(key="arn", value=self.principal_arn)],
        )

    @property
    def as_node(self) -> None:
        return None

    @property
    def access_policies(self) -> Iterator[Edge]:
        for policy in self.policies:
            eks_groups = AWS_EKS_ACCESS_POLICY_GROUPS.get(
                policy.policy_arn.split("/")[-1], ["system:authenticated"]
            )
            for group_name in eks_groups:
                end = ConditionalEdgePath(
                    kind=nk.K8S_GROUP,
                    property_matchers=[
                        PropertyMatch(key="name", value=group_name.upper()),
                        PropertyMatch(key="cluster", value=self.cluster_name),
                    ],
                )
                yield Edge(start=self.principal_path, end=end, kind=ek.K8S_MEMBER_OF)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self.access_policies
