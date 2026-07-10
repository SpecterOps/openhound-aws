from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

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


class OrgPolicyTarget(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    target_id: str = Field(alias="TargetId")
    type: str = Field(alias="Type")


@dataclass
class ServiceControlPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations service control policy.

    Attributes:
        policy_id: AWS Organizations policy ID.
        policy_name: AWS Organizations policy name.
        content: Raw SCP policy document content.
        aws_managed: Whether this is an AWS-managed Organizations policy.
    """

    policy_id: str
    policy_name: str
    content: str
    aws_managed: bool = False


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
            description="AWS account has an effective service control policy",
        )
    ],
)
class ServiceControlPolicyTarget(BaseModel):
    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    target_id: str = Field(alias="TargetId")
    type: str = Field(alias="Type")


class ServiceControlPolicy(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    policy_id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    policy_name: str = Field(alias="Name")
    description: str = Field(alias="Description")
    content: dict | None = Field(alias="Content", default=None)
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    type: str = Field(alias="Type")
    targets: list[ServiceControlPolicyTarget] = Field(alias="Targets")

    @property
    def as_node(self) -> AWSNode:
        properties = ServiceControlPolicyProperties(
            name=self.policy_name,
            displayname=self.policy_name,
            aws_region="global",
            arn=self.arn,
            # TODO: Implement this when findings are ready
            # environmentid=account_node_id(self.account_id),
            created_at=None,
            policy_id=self.policy_id,
            policy_name=self.policy_name,
            content=self.content,
            aws_managed=self.aws_managed,
        )
        return AWSNode(kinds=[nk.SERVICE_CONTROL_POLICY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        policy_path = EdgePath(value=self.as_node.id, match_by="id")

        for policy_target in self.targets:
            yield Edge(
                kind=ek.HAS_SCP,
                start=ConditionalEdgePath(
                    kind=nk.ACCOUNT,
                    property_matchers=[
                        PropertyMatch(key="arn", value=policy_target.arn)
                    ],
                ),
                end=policy_path,
            )
