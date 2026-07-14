from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import AWSNode, Edge, NodeProperties, account_node_id
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


@dataclass
class AccountProperties(NodeProperties):
    account_id: str


@app.asset(
    description="AWS Account asset, returns a node representing the collected AWS account.",
    node=NodeDef(
        kind=nk.ACCOUNT,
        properties=AccountProperties,
        description="AWS account node",
        icon="cloud",
        color="#FF9900",
    ),
)
class Account(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    arn: str | None = Field(alias="Arn", default=None)
    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> AWSNode:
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
        return AWSNode(kinds=[nk.ACCOUNT], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
