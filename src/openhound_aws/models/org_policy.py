import json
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
    model_config = ConfigDict(populate_by_name=True)

    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    target_id: str = Field(alias="TargetId")
    type: str = Field(alias="Type")


@dataclass
class ServiceControlPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations service control policy.

    Attributes:
        policy_id: AWS Organizations policy ID.
        policy_name: AWS Organizations policy name.
        policy_description: AWS Organizations policy description.
        content: Raw SCP policy document content.
        aws_managed: Whether this is an AWS-managed Organizations policy.
        policy_type: AWS Organizations policy type.
    """

    policy_id: str
    policy_name: str
    policy_description: str | None = None
    content: str | None = None
    aws_managed: bool = False
    policy_type: str | None = None


@dataclass
class ResourceControlPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations resource control policy.

    Attributes:
        policy_id: AWS Organizations policy ID.
        policy_name: AWS Organizations policy name.
        policy_description: AWS Organizations policy description.
        content: Raw RCP policy document content.
        aws_managed: Whether this is an AWS-managed Organizations policy.
        policy_type: AWS Organizations policy type.
    """

    policy_id: str
    policy_name: str
    policy_description: str | None = None
    content: str | None = None
    aws_managed: bool = False
    policy_type: str | None = None


def _account_policy_edges(
    policy_node: AWSNode, targets: list[OrganizationPolicyTarget], edge_kind: str
) -> Iterator[Edge]:
    policy_path = EdgePath(value=policy_node.id, match_by="id")

    for policy_target in targets:
        if policy_target.type.upper() != "ACCOUNT":
            continue

        yield Edge(
            kind=edge_kind,
            start=ConditionalEdgePath(
                kind=nk.ACCOUNT,
                property_matchers=[
                    PropertyMatch(key="account_id", value=policy_target.target_id)
                ],
            ),
            end=policy_path,
        )


@app.asset(
    description="AWS Organizations service control policy asset.",
    node=NodeDef(
        kind=nk.SERVICE_CONTROL_POLICY,
        properties=ServiceControlPolicyProperties,
        description="AWS service control policy node",
        icon="shield",
        color="#FF5722",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SERVICE_CONTROL_POLICY,
            kind=ek.HAS_SCP,
            description="AWS account has a directly attached service control policy",
        )
    ],
)
class ServiceControlPolicy(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    description: str | None = Field(alias="Description", default=None)
    content: dict | None = Field(alias="Content", default=None)
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    type: str = Field(alias="Type")
    targets: list[OrganizationPolicyTarget] = Field(
        alias="Targets", default_factory=list
    )

    @property
    def as_node(self) -> AWSNode:
        properties = ServiceControlPolicyProperties(
            name=self.name,
            displayname=self.name,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=None,
            policy_id=self.id,
            policy_name=self.name,
            policy_description=self.description,
            content=(
                json.dumps(self.content)
                if self.content is not None
                else None
            ),
            aws_managed=self.aws_managed,
            policy_type=self.type,
        )
        return AWSNode(kinds=[nk.SERVICE_CONTROL_POLICY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from _account_policy_edges(self.as_node, self.targets, ek.HAS_SCP)


@app.asset(
    description="AWS Organizations resource control policy asset.",
    node=NodeDef(
        kind=nk.RESOURCE_CONTROL_POLICY,
        properties=ResourceControlPolicyProperties,
        description="AWS resource control policy node",
        icon="shield-check",
        color="#0284C7",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.RESOURCE_CONTROL_POLICY,
            kind=ek.HAS_RCP,
            description="AWS account has a directly attached resource control policy",
        )
    ],
)
class ResourceControlPolicy(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    description: str | None = Field(alias="Description", default=None)
    content: dict | None = Field(alias="Content", default=None)
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    type: str = Field(alias="Type")
    targets: list[OrganizationPolicyTarget] = Field(
        alias="Targets", default_factory=list
    )

    @property
    def as_node(self) -> AWSNode:
        properties = ResourceControlPolicyProperties(
            name=self.name,
            displayname=self.name,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=None,
            policy_id=self.id,
            policy_name=self.name,
            policy_description=self.description,
            content=(
                json.dumps(self.content, sort_keys=True, separators=(",", ":"))
                if self.content is not None
                else None
            ),
            aws_managed=self.aws_managed,
            policy_type=self.type,
        )
        return AWSNode(kinds=[nk.RESOURCE_CONTROL_POLICY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from _account_policy_edges(self.as_node, self.targets, ek.HAS_RCP)
