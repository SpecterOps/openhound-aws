from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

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
class UserProperties(NodeProperties):
    user_id: str
    path: str
    password_last_used: Optional[datetime] = None


@app.asset(
    description="AWS User asset, returns a node representing an AWS User.",
    node=NodeDef(
        kind=nk.USER,
        properties=UserProperties,
        description="AWS User node",
        icon="user",
        color="#38BDF8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.USER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM user",
        )
    ],
)
class User(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    user_name: str = Field(alias="UserName")
    user_id: str = Field(alias="UserId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    password_last_used: Optional[datetime] = Field(
        alias="PasswordLastUsed", default=None
    )
    permissions_boundary: dict | None = Field(alias="PermissionsBoundary", default=None)
    account_id: Optional[str] = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> AWSNode:
        properties = UserProperties(
            name=self.user_name,
            displayname=self.user_name,
            aws_account_id=self.account_id,
            aws_region="global",
            user_id=self.user_id,
            arn=self.arn,
            path=self.path,
            password_last_used=self.password_last_used,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
        )
        node = AWSNode(kinds=[nk.USER], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
