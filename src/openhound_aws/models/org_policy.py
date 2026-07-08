from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    ConditionalEdgePath,
    Edge,
    EdgePath,
    NodeProperties,
    PropertyMatch,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


class OrganizationPolicyTarget(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    target_id: str = Field(alias="TargetId")
    target_type: str = Field(alias="Type")
    arn: str | None = Field(alias="Arn", default=None)
    name: str | None = Field(alias="Name", default=None)


@dataclass
class OrganizationPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations policy."""

    policy_id: str
    policy_name: str
    policy_type: str
    content: str
    aws_managed: bool = False
    description: str | None = None


class OrganizationPolicy(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    node_kind: ClassVar[str]
    edge_kind: ClassVar[str]

    account_id: str = Field(alias="AccountId")
    policy_id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    policy_name: str = Field(alias="Name")
    description: str | None = Field(alias="Description", default=None)
    content: str = Field(alias="Content", default="{}")
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    policy_type: str = Field(alias="Type")
    targets: list[OrganizationPolicyTarget] = Field(
        alias="Targets", default_factory=list
    )
    account_ids: list[str] = Field(alias="AccountIds", default_factory=list)

    @property
    def as_node(self) -> AWSNode:
        properties = OrganizationPolicyProperties(
            name=self.policy_name,
            displayname=self.policy_name,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=None,
            policy_id=self.policy_id,
            policy_name=self.policy_name,
            policy_type=self.policy_type,
            content=self.content,
            aws_managed=self.aws_managed,
            description=self.description,
        )
        return AWSNode(kinds=[self.node_kind], properties=properties)

    @property
    def _effective_account_ids(self) -> list[str]:
        if self.account_ids:
            return self.account_ids
        return [
            target.target_id
            for target in self.targets
            if target.target_type == "ACCOUNT"
        ]

    @property
    def edges(self) -> Iterator[Edge]:
        policy_path = EdgePath(value=self.as_node.id, match_by="id")

        for account_id in self._effective_account_ids:
            yield Edge(
                kind=self.edge_kind,
                start=ConditionalEdgePath(
                    kind=nk.ACCOUNT,
                    property_matchers=[
                        PropertyMatch(key="account_id", value=account_id)
                    ],
                ),
                end=policy_path,
            )


@app.asset(
    description="AWS Organizations service control policy asset.",
    node=NodeDef(
        kind=nk.SERVICE_CONTROL_POLICY,
        properties=OrganizationPolicyProperties,
        description="AWS service control policy node",
        icon="shield",
        color="#FF5722",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SERVICE_CONTROL_POLICY,
            kind=ek.HAS_SCP,
            description="AWS account has an effective service control policy",
        )
    ],
)
class ServiceControlPolicy(OrganizationPolicy):
    node_kind: ClassVar[str] = nk.SERVICE_CONTROL_POLICY
    edge_kind: ClassVar[str] = ek.HAS_SCP


@app.asset(
    description="AWS Organizations resource control policy asset.",
    node=NodeDef(
        kind=nk.RESOURCE_CONTROL_POLICY,
        properties=OrganizationPolicyProperties,
        description="AWS resource control policy node",
        icon="shield-halved",
        color="#FF7043",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.RESOURCE_CONTROL_POLICY,
            kind=ek.HAS_RCP,
            description="AWS account has an effective resource control policy",
        )
    ],
)
class ResourceControlPolicy(OrganizationPolicy):
    node_kind: ClassVar[str] = nk.RESOURCE_CONTROL_POLICY
    edge_kind: ClassVar[str] = ek.HAS_RCP
