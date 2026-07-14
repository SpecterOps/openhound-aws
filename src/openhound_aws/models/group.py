from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


@dataclass
class GroupProperties(NodeProperties):
    group_id: str
    path: str


@app.asset(
    description="AWS Group asset, returns a node representing an AWS Group.",
    node=NodeDef(
        kind=nk.GROUP,
        properties=GroupProperties,
        icon="user-group",
        description="AWS Group node",
        color="#A78BFA",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.GROUP,
            kind=ek.CONTAINS,
            description="AWS account contains IAM group",
        )
    ],
)
class Group(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:group"

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    account_id: str | None = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> AWSNode:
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
        node = AWSNode(kinds=[nk.GROUP], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
