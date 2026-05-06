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

    version: str | None = None
    status: str | None = None
    endpoint: str | None = None
    role_arn: str | None = None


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
    def principal_guid(self) -> str:
        node_type = self._ENTITY_NODE_TYPES[self.entity_type]
        return AWSNode.guid(
            name=self.principal_arn,
            node_type=node_type,
            account_id=self.account_id,
            scope="global",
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
            start = EdgePath(value=self.principal_guid, match_by="id")
            for group_name in eks_groups:
                end = ConditionalEdgePath(
                    kind=nk.K8S_GROUP,
                    property_matchers=[
                        PropertyMatch(key="name", value=group_name.upper()),
                        PropertyMatch(key="cluster", value=self.cluster_name),
                    ],
                )
                yield Edge(start=start, end=end, kind=ek.K8S_MEMBER_OF)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self.access_policies
