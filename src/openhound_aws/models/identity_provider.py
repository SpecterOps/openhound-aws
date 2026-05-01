from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field
from openhound_aws.graph import (
    Edge,
    Node,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import nodes as nk
from openhound.core.asset import BaseAsset
from dataclasses import dataclass


@dataclass
class ExtendedProperties(NodeProperties):
    provider_type: str
    url: Optional[str] = None


@dataclass
class IdentityProviderNode(Node):
    properties: ExtendedProperties


class IdentityProvider(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    provider_arn: str = Field(alias="ProviderArn")
    provider_type: str = Field(alias="ProviderType")
    create_date: datetime = Field(alias="CreateDate")
    account_id: Optional[str] = Field(alias="AccountId", default=None)
    url: Optional[str] = Field(alias="Url", default=None)

    @property
    def as_node(self):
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
        node = IdentityProviderNode(
            kinds=[nk.AWS_IDENTITY_PROVIDER], properties=properties
        )
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    # @classmethod
    # def from_input(cls, **kwargs) -> "IdentityProviderNode":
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
    #     node = cls(kinds=[nk.AWS_IDENTITY_PROVIDER], properties=properties)
    #     node.attach_context(model.account_id)
    #     return node
