from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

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
class SAMLProviderProperties(NodeProperties):
    """Properties for an AWS IAM SAML provider.

    Attributes:
        provider_name: The IAM SAML provider name parsed from its ARN.
        collected: Whether the provider was enumerated directly from IAM.
        valid_until: The provider metadata expiration timestamp.
        tags: Tags attached to the SAML provider.
    """

    provider_name: str
    collected: bool = True
    valid_until: str | None = None
    tags: list[dict[str, str]] | None = None


@app.asset(
    description="AWS IAM SAML provider asset.",
    node=NodeDef(
        kind=nk.SAML_PROVIDER,
        properties=SAMLProviderProperties,
        description="AWS SAML provider node",
        icon="id-badge",
        color="#3F51B5",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SAML_PROVIDER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM SAML provider",
        )
    ],
)
class SAMLProvider(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    arn: str = Field(alias="Arn")
    create_date: datetime | None = Field(alias="CreateDate", default=None)
    valid_until: datetime | None = Field(alias="ValidUntil", default=None)
    tags: list[dict[str, str]] | None = Field(alias="Tags", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    collected: bool = Field(alias="Collected", default=True)

    @property
    def provider_name(self) -> str:
        return self.arn.rsplit("/", 1)[-1]

    @staticmethod
    def _datetime_property(value: datetime | None) -> str | None:
        if value is None:
            return None
        return value.isoformat()

    @property
    def as_node(self) -> AWSNode:
        account_id = self.account_id or "unknown"
        properties = SAMLProviderProperties(
            name=f"{account_id}:{self.provider_name}",
            displayname=self.provider_name,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=self._datetime_property(self.create_date),
            provider_name=self.provider_name,
            collected=self.collected,
            valid_until=self._datetime_property(self.valid_until),
            tags=self.tags,
        )
        return AWSNode(kinds=[nk.SAML_PROVIDER], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
