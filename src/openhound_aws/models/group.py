from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field
from openhound.core.asset import BaseAsset, NodeDef
from openhound_aws.graph import Node, NodeProperties, Edge
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from dataclasses import dataclass


@dataclass
class ExtendedProperties(NodeProperties):
    group_id: str
    path: str


@dataclass
class GroupNode(Node):
    properties: ExtendedProperties


@app.asset(
    description="AWS Group asset, returns a node representing an AWS Group.",
    node=NodeDef(
        kind=nk.AWS_GROUP, icon="user-group", description="AWS Group node"
    ),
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
        properties = ExtendedProperties(
            name=self.group_name,
            displayname=self.group_name,
            aws_account_id=self.account_id,
            aws_region="global",
            group_id=self.group_id,
            arn=self.arn,
            path=self.path,
            created_at=self.create_date,
        )
        node = GroupNode(kinds=[nk.AWS_GROUP], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
