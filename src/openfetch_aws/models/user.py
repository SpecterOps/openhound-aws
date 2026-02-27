from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import ConfigDict, Field
from openfetch_aws.graph import Node, NodeProperties, NodeTypes, Edge
from openfetch.core.asset import EdgeDef, BaseAsset, NodeDef
from openfetch_aws.main import app
from dataclasses import dataclass


@dataclass
class ExtendedProperties(NodeProperties):
    user_id: str
    path: str
    password_last_used: Optional[datetime] = None


@dataclass
class UserNode(Node):
    properties: ExtendedProperties


@app.asset(
    description="AWS User asset, returns a node representing an AWS User.",
    node=NodeDef(kind=NodeTypes.AWSUser, description="AWS User node", icon="user"),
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
    account_id: Optional[str] = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> "UserNode":
        properties = ExtendedProperties(
            name=self.user_name,
            displayname=self.user_name,
            aws_account_id=self.account_id,
            aws_region="global",
            user_id=self.user_id,
            arn=self.arn,
            path=self.path,
            password_last_used=self.password_last_used,
            created_at=self.create_date,
        )
        node = UserNode(kinds=[NodeTypes.AWSUser.value], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
