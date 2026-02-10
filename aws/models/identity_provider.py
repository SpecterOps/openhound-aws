from collections.abc import Iterator
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field
from openfetch.sources.aws.graph import Node, NodeProperties, NodeTypes, Edge
from openfetch.core.asset import BaseAsset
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
            created_at=self.create_date,
        )
        node = IdentityProviderNode(
            kinds=[NodeTypes.AWSIdentityProvider.value], properties=properties
        )
        # node.attach_context(self.account_id)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()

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
    #     node = cls(kinds=[NodeTypes.AWSIdentityProvider.value], properties=properties)
    #     node.attach_context(model.account_id)
    #     return node
