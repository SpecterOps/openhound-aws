from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import ConfigDict, Field
from openhound_aws.graph import Node, NodeProperties, Edge
from openhound.core.asset import BaseAsset, NodeDef
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from dataclasses import dataclass


@dataclass
class ExtendedProperties(NodeProperties):
    role_id: str
    path: str
    description: Optional[str] = None
    assume_role_policy: Optional[dict] = None


@dataclass
class RoleNode(Node):
    properties: ExtendedProperties


@app.asset(
    description="AWS Role asset, returns a node representing an AWS Role.",
    node=NodeDef(kind=nk.AWS_ROLE, description="AWS role", icon="id-badge"),
)
class Role(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    role_name: str = Field(alias="RoleName")
    role_id: str = Field(alias="RoleId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    assume_role_policy_document: Optional[dict] = Field(
        alias="AssumeRolePolicyDocument", default=None
    )
    description: Optional[str] = Field(alias="Description", default=None)
    account_id: Optional[str] = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> "RoleNode":
        properties = ExtendedProperties(
            name=self.role_name,
            displayname=self.role_name,
            aws_account_id=self.account_id,
            role_id=self.role_id,
            aws_region="global",
            arn=self.arn,
            path=self.path,
            assume_role_policy=self.assume_role_policy_document,
            description=self.description,
            created_at=self.create_date,
        )
        node = RoleNode(kinds=[nk.AWS_ROLE], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
