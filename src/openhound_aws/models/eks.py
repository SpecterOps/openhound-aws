import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    ConditionalEdgePath,
    PropertyMatch,
)
from pydantic import BaseModel, ConfigDict, Field, RootModel

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    PermissionEdgeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.collection import ReadStatus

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


class EKSClusterOIDCIdentity(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    issuer: str | None = Field(alias="issuer", default=None)


class EKSClusterIdentity(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    oidc: EKSClusterOIDCIdentity | None = Field(alias="oidc", default=None)


class EKSTags(RootModel[dict[str, str]]):
    pass


@dataclass
class EKSClusterProperties(NodeProperties):
    """Properties for the EKS cluster node.

    Attributes:
        version: Kubernetes version running on the EKS cluster.
        status: Current EKS cluster status.
        endpoint: Kubernetes API server endpoint.
        role_arn: IAM role ARN used by the EKS control plane.
        platform_version: EKS platform version running on the cluster.
        oidc_issuer: OIDC issuer URL configured for IAM roles for service accounts.
        tags: AWS tags formatted as `key=value` strings.
    """

    version: str | None = None
    status: str | None = None
    endpoint: str | None = None
    role_arn: str | None = None
    platform_version: str | None = None
    oidc_issuer: str | None = None
    tags: list[str] | None = None


@dataclass
class IRSAEdgeProperties(PermissionEdgeProperties):
    """Properties describing an EKS workload's IRSA role assumption.

    Attributes:
        oidc_issuer: OIDC issuer matched between the EKS cluster and role trust.
        irsa_subject: Allowed Kubernetes service-account subject.
        irsa_subject_operator: Trust-condition operator applied to the subject.
        irsa_audience: Allowed OIDC audience.
        is_scoped: Whether the trust includes a Kubernetes service-account subject.
    """

    oidc_issuer: str | None = None
    irsa_subject: str | None = None
    irsa_subject_operator: str | None = None
    irsa_audience: str | None = None
    is_scoped: bool = False


def _extract_irsa_trust_details(
    oidc_issuer: str,
    conditions: str,
) -> tuple[str, str, str, bool]:
    """Extract IRSA subject and audience details from role trust conditions."""
    try:
        condition_document = json.loads(conditions)
    except (TypeError, ValueError):
        condition_document = {}

    subject = None
    subject_operator = ""
    audience = None
    if isinstance(condition_document, dict):
        issuer_path = oidc_issuer.removeprefix("https://").rstrip("/")
        for operator, clauses in condition_document.items():
            if not isinstance(clauses, dict):
                continue
            for key, value in clauses.items():
                if not isinstance(key, str) or issuer_path not in key:
                    continue
                if key.endswith(":sub"):
                    subject = value
                    subject_operator = operator
                elif key.endswith(":aud"):
                    audience = value

    return (
        json.dumps(subject) if subject else "",
        subject_operator,
        json.dumps(audience) if audience else "",
        bool(subject),
    )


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
        EdgeDef(
            start=nk.EKS_CLUSTER,
            end=nk.ROLE,
            kind=ek.CAN_ASSUME_ROLE_VIA_IRSA,
            description="EKS cluster workloads can assume an IAM role through IRSA",
        ),
    ],
)
class EKSCluster(ReadStatus, BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "eks"
    resource_type: ClassVar[str] = "eks:cluster"

    name: str = Field(alias="name")
    arn: str | None = Field(alias="arn", default=None)
    status: str | None = Field(alias="status", default=None)
    version: str | None = Field(alias="version", default=None)
    created_at: datetime | None = Field(alias="createdAt", default=None)
    endpoint: str | None = Field(alias="endpoint", default=None)
    role_arn: str | None = Field(alias="roleArn", default=None)
    platform_version: str | None = Field(alias="platformVersion", default=None)
    identity: EKSClusterIdentity | None = Field(alias="identity", default=None)
    tags: EKSTags | None = Field(alias="tags", default=None)
    account_id: str | None = Field(alias="accountId", default=None)
    region: str | None = Field(alias="region", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{key}={value}" for key, value in self.tags.root.items()]

    @property
    def as_node(self) -> AWSNode | None:
        # ListClusters supplies names only. Retain the partial row without
        # inventing a provider ARN when DescribeCluster cannot supply it.
        if self.arn is None:
            return None
        properties = EKSClusterProperties(
            **self.read_status_properties,
            name=f"{self.account_id}:{self.name}",
            displayname=self.name,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            version=self.version,
            status=self.status,
            endpoint=self.endpoint,
            role_arn=self.role_arn,
            platform_version=self.platform_version,
            oidc_issuer=(
                self.identity.oidc.issuer
                if self.identity is not None and self.identity.oidc is not None
                else None
            ),
            tags=self.tags_flat,
            environmentid=account_node_id(self.account_id),
        )
        return AWSNode(kinds=[nk.EKS_CLUSTER], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        if node := self.as_node:
            yield from account_contains(node)

    @property
    def _managed_by_edges(self) -> Iterator[Edge]:
        start = ConditionalEdgePath(
            kind=nk.K8S_CLUSTER,
            property_matchers=[PropertyMatch(key="name", value=self.name.upper())],
        )
        if (node := self.as_node) is None:
            return
        end = EdgePath(value=node.id, match_by="id")
        yield Edge(start=start, end=end, kind=ek.K8S_MANAGED_BY)

    @property
    def _irsa_role_edges(self) -> Iterator[Edge]:
        if (node := self.as_node) is None or self.arn is None:
            return
        start = EdgePath(value=node.id, match_by="id")
        for role_arn, oidc_issuer, conditions in self._lookup.eks_irsa_roles(self.arn):
            if role_arn == node.id:
                continue
            subject, subject_operator, audience, is_scoped = (
                _extract_irsa_trust_details(oidc_issuer, conditions)
            )
            yield Edge(
                kind=ek.CAN_ASSUME_ROLE_VIA_IRSA,
                start=start,
                end=EdgePath(value=role_arn, match_by="id"),
                properties=IRSAEdgeProperties(
                    is_traversable=True,
                    trust_policy_conditions=conditions,
                    has_trust_policy_conditions=bool(conditions),
                    oidc_issuer=oidc_issuer,
                    irsa_subject=subject,
                    irsa_subject_operator=subject_operator,
                    irsa_audience=audience,
                    is_scoped=is_scoped,
                ),
            )

    @property
    def edges(self) -> Iterator[Edge]:
        if self.arn is None:
            return
        yield from self._containment_edges
        # yield from self._managed_by_edges
        yield from self._irsa_role_edges


class EKSNodeGroupScalingConfig(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    min_size: int | None = Field(alias="minSize", default=None)
    max_size: int | None = Field(alias="maxSize", default=None)
    desired_size: int | None = Field(alias="desiredSize", default=None)


@dataclass
class EKSNodeGroupProperties(NodeProperties):
    """Properties for the EKS managed node group node.

    Attributes:
        cluster_name: Name of the EKS cluster that owns the node group.
        cluster_arn: ARN of the EKS cluster that owns the node group.
        node_role: IAM role ARN used by nodes in the node group.
        status: Current EKS node group status.
        ami_type: AMI type used by the node group.
        capacity_type: Node group capacity type.
        instance_types: EC2 instance types used by the node group.
        min_size: Minimum configured node count.
        max_size: Maximum configured node count.
        desired_size: Desired configured node count.
        tags: AWS tags attached to the node group.
    """

    cluster_name: str | None = None
    cluster_arn: str | None = None
    node_role: str | None = None
    status: str | None = None
    ami_type: str | None = None
    capacity_type: str | None = None
    instance_types: list[str] | None = None
    min_size: int | None = None
    max_size: int | None = None
    desired_size: int | None = None
    tags: list[str] | None = None


@app.asset(
    description="AWS EKS managed node group asset, returns a node representing an EKS node group.",
    node=NodeDef(
        kind=nk.EKS_NODE_GROUP,
        properties=EKSNodeGroupProperties,
        description="AWS EKS managed node group node",
        icon="server",
        color="#38BDF8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.EKS_NODE_GROUP,
            kind=ek.CONTAINS,
            description="AWS account contains EKS node group",
        ),
        EdgeDef(
            start=nk.EKS_CLUSTER,
            end=nk.EKS_NODE_GROUP,
            kind=ek.CLUSTER_HAS_NODE_GROUP,
            description="EKS cluster contains managed node group",
        ),
        EdgeDef(
            start=nk.EKS_NODE_GROUP,
            end=nk.ROLE,
            kind=ek.NODE_GROUP_HAS_ROLE,
            description="EKS managed node group uses IAM node role",
        ),
    ],
)
class EKSNodeGroup(ReadStatus, BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    nodegroup_name: str = Field(alias="nodegroupName")
    nodegroup_arn: str | None = Field(alias="nodegroupArn", default=None)
    cluster_name: str | None = Field(alias="clusterName", default=None)
    cluster_arn: str | None = Field(alias="clusterArn", default=None)
    node_role: str | None = Field(alias="nodeRole", default=None)
    status: str | None = Field(alias="status", default=None)
    ami_type: str | None = Field(alias="amiType", default=None)
    capacity_type: str | None = Field(alias="capacityType", default=None)
    instance_types: list[str] | None = Field(alias="instanceTypes", default=None)
    scaling_config: EKSNodeGroupScalingConfig | None = Field(
        alias="scalingConfig", default=None
    )
    tags: EKSTags | None = Field(alias="tags", default=None)
    account_id: str | None = Field(alias="accountId", default=None)
    region: str | None = Field(alias="region", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{key}={value}" for key, value in self.tags.root.items()]

    @property
    def as_node(self) -> AWSNode | None:
        # The native ARN contains an opaque ID absent from ListNodegroups.
        # Keep the partial collection row; graph output needs the provider ARN.
        if self.nodegroup_arn is None:
            return None
        properties = EKSNodeGroupProperties(
            **self.read_status_properties,
            name=f"{self.account_id}:{self.nodegroup_name}",
            displayname=self.nodegroup_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.nodegroup_arn,
            environmentid=account_node_id(self.account_id),
            cluster_name=self.cluster_name,
            cluster_arn=self.cluster_arn,
            node_role=self.node_role,
            status=self.status,
            ami_type=self.ami_type,
            capacity_type=self.capacity_type,
            instance_types=self.instance_types,
            min_size=self.scaling_config.min_size if self.scaling_config else None,
            max_size=self.scaling_config.max_size if self.scaling_config else None,
            desired_size=(
                self.scaling_config.desired_size if self.scaling_config else None
            ),
            tags=self.tags_flat,
        )
        return AWSNode(kinds=[nk.EKS_NODE_GROUP], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        if node := self.as_node:
            yield from account_contains(node)

    @property
    def _cluster_edges(self) -> Iterator[Edge]:
        if self.cluster_arn and (node := self.as_node) and self.cluster_arn != node.id:
            yield Edge(
                kind=ek.CLUSTER_HAS_NODE_GROUP,
                start=EdgePath(value=self.cluster_arn, match_by="id"),
                end=EdgePath(value=node.id, match_by="id"),
            )

    @property
    def _role_edges(self) -> Iterator[Edge]:
        if self.node_role and (node := self.as_node) and self.node_role != node.id:
            yield Edge(
                kind=ek.NODE_GROUP_HAS_ROLE,
                start=EdgePath(value=node.id, match_by="id"),
                end=EdgePath(value=self.node_role, match_by="id"),
            )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._cluster_edges
        yield from self._role_edges


class AccessScope(BaseModel):
    type: str
    namespaces: list[str]


class AccessPolicy(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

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
class EKSAccessEntry(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    cluster_name: str = Field(alias="clusterName")
    principal_arn: str = Field(alias="principalArn")
    access_entry_arn: str | None = Field(alias="accessEntryArn", default=None)
    kubernetes_groups: list[str] = Field(alias="kubernetesGroups", default_factory=list)
    account_id: str = Field(alias="accountId")
    policies: list[AccessPolicy] = Field(default_factory=list)
    region: str
    username: str | None = None

    @property
    def principal_path(self) -> EdgePath:
        return EdgePath(value=self.principal_arn, match_by="id")

    @property
    def as_node(self) -> None:
        return None

    @property
    def _access_policy_edges(self) -> Iterator[Edge]:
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
        # yield from self._access_policy_edges
        yield from ()
