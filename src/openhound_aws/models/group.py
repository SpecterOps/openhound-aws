from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from openhound_aws.graph import (
    Edge,
    Node,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from dataclasses import dataclass


@dataclass
class GroupProperties(NodeProperties):
    group_id: str
    path: str


@dataclass
class GroupNode(Node):
    properties: GroupProperties


@app.asset(
    description="AWS Group asset, returns a node representing an AWS Group.",
    node=NodeDef(
        kind=nk.AWS_GROUP,
        properties=GroupProperties,
        icon="user-group",
        description="AWS Group node",
    ),
    edges=[
        EdgeDef(
            start=nk.AWS_ACCOUNT,
            end=nk.AWS_GROUP,
            kind=ek.AWS_CONTAINS,
            description="AWS account contains IAM group",
        )
    ],
)
class Group(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    account_id: Optional[str] = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> "GroupNode":
        properties = GroupProperties(
            name=self.group_name,
            displayname=self.group_name,
            aws_account_id=self.account_id,
            aws_region="global",
            group_id=self.group_id,
            arn=self.arn,
            path=self.path,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
        )
        node = GroupNode(kinds=[nk.AWS_GROUP], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
