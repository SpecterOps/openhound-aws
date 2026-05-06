from collections.abc import Iterator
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
from dataclasses import dataclass


@dataclass
class ExtendedProperties(NodeProperties):
    provider_type: str
    url: Optional[str] = None


@app.asset(
    description="AWS Identity Provider asset, returns a node representing an IAM identity provider.",
    node=NodeDef(
        kind=nk.IDENTITY_PROVIDER,
        properties=ExtendedProperties,
        description="AWS identity provider node",
        icon="id-badge",
        color="#22D3EE",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.IDENTITY_PROVIDER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM identity provider",
        )
    ],
)
class IdentityProvider(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    provider_arn: str = Field(alias="ProviderArn")
    provider_type: str = Field(alias="ProviderType")
    create_date: datetime = Field(alias="CreateDate")
    account_id: Optional[str] = Field(alias="AccountId", default=None)
    url: Optional[str] = Field(alias="Url", default=None)

    @property
    def as_node(self) -> AWSNode:
        display_name = self.provider_arn.split("/")[-1]
        properties = ExtendedProperties(
            name=self.provider_arn,
            displayname=display_name,
            aws_account_id=self.account_id,
            provider_type=self.provider_type,
            aws_region="global",
            arn=self.provider_arn,
            url=self.url,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
        )
        node = AWSNode(kinds=[nk.IDENTITY_PROVIDER], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    # @classmethod
    # def from_input(cls, **kwargs) -> AWSNode:
    #     model = IdentityProvider(**kwargs)
    #     display_name = model.provider_arn.split("/")[-1]
    #     properties = IdentityProviderProperties(
    #         name=model.provider_arn,
    #         displayname=display_name,
    #         aws_account_id=model.account_id,
    #         provider_type=model.provider_type,
    #         arn=model.provider_arn,
    #         url=model.url,
    #         created_at=model.create_date,
    #     )
    #     node = cls(kinds=[nk.IDENTITY_PROVIDER], properties=properties)
    #     node.attach_context(model.account_id)
    #     return node
