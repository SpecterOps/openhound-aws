from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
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
class ExtendedProperties(NodeProperties):
    """Properties for a generic IAM identity provider node.

    Attributes:
        provider_type: IAM identity provider type.
        create_date: Timestamp when the provider was created.
        url: Identity provider URL.
    """

    provider_type: str
    create_date: str
    url: str | None = None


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
    model_config = ConfigDict(populate_by_name=True)

    provider_arn: str = Field(alias="ProviderArn")
    provider_type: str = Field(alias="ProviderType")
    create_date: datetime = Field(alias="CreateDate")
    account_id: str | None = Field(alias="AccountId", default=None)
    url: str | None = Field(alias="Url", default=None)

    @property
    def as_node(self) -> AWSNode:
        display_name = self.provider_arn.split("/")[-1]
        properties = ExtendedProperties(
            name=self.provider_arn,
            displayname=display_name,
            account_id=self.account_id,
            provider_type=self.provider_type,
            create_date=self.create_date.isoformat(),
            region="global",
            arn=self.provider_arn,
            url=self.url,
            environmentid=account_node_id(self.account_id),
        )
        node = AWSNode(kinds=[nk.IDENTITY_PROVIDER], properties=properties)
        return node

    @property
    def edges(self) -> Iterator[Edge]:
        yield from account_contains(self.as_node)

    # @classmethod
    # def from_input(cls, **kwargs) -> AWSNode:
    #     model = IdentityProvider(**kwargs)
    #     display_name = model.provider_arn.split("/")[-1]
    #     properties = IdentityProviderProperties(
    #         name=model.provider_arn,
    #         displayname=display_name,
    #         account_id=model.account_id,
    #         provider_type=model.provider_type,
    #         arn=model.provider_arn,
    #         url=model.url,
    #     )
    #     node = cls(kinds=[nk.IDENTITY_PROVIDER], properties=properties)
    #     node.attach_context(model.account_id)
    #     return node
