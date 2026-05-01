from collections.abc import Iterator
from dataclasses import dataclass

from openhound.core.asset import BaseAsset, NodeDef
from openhound_aws.graph import Edge, Node, NodeProperties, account_node_id
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from pydantic import ConfigDict, Field


@dataclass
class AccountProperties(NodeProperties):
    account_id: str


@dataclass
class AccountNode(Node):
    properties: AccountProperties


@app.asset(
    description="AWS Account asset, returns a node representing the collected AWS account.",
    node=NodeDef(
        kind=nk.AWS_ACCOUNT,
        properties=AccountProperties,
        description="AWS account node",
        icon="cloud",
    ),
)
class Account(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> AccountNode:
        properties = AccountProperties(
            name=self.account_id,
            displayname=self.account_id,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=None,
            environmentid=account_node_id(self.account_id),
            created_at=None,
            account_id=self.account_id,
        )
        return AccountNode(kinds=[nk.AWS_ACCOUNT], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
