from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)

SAML_PROVIDER_PERMISSION_ACTIONS = actions_for_resource_type("iam:saml-provider") - {
    "iam:CreateSAMLProvider"
}


class SAMLProviderTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


@dataclass
class SAMLProviderProperties(NodeProperties):
    """Properties for the AWS SAML provider node.

    Attributes:
        provider_name: The provider name derived from the provider ARN.
        create_date: Timestamp when the provider was created.
        valid_until: The optional SAML provider expiration timestamp.
        tags: Optional IAM tags attached to the provider.
    """

    provider_name: str
    create_date: str | None = None
    valid_until: str | None = None
    tags: list[str] | None = None


@app.asset(
    description="AWS SAML provider asset, returns a node representing an IAM SAML identity provider.",
    node=NodeDef(
        kind=nk.SAML_PROVIDER,
        properties=SAMLProviderProperties,
        description="AWS SAML identity provider node",
        icon="id-badge",
        color="#22D3EE",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SAML_PROVIDER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM SAML identity provider",
        ),
        *permission_edge_definitions(
            "iam:saml-provider", SAML_PROVIDER_PERMISSION_ACTIONS
        ),
    ],
)
class SAMLProvider(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:saml-provider"

    arn: str = Field(alias="Arn")
    account_id: str | None = Field(alias="AccountId", default=None)
    create_date: datetime | None = Field(alias="CreateDate", default=None)
    valid_until: datetime | None = Field(alias="ValidUntil", default=None)
    tags: list[SAMLProviderTags] | None = Field(alias="Tags", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def provider_name(self) -> str:
        return self.arn.rsplit("/", 1)[-1]

    @property
    def as_node(self) -> AWSNode:
        properties = SAMLProviderProperties(
            name=self.provider_name,
            displayname=self.provider_name,
            account_id=self.account_id,
            provider_name=self.provider_name,
            region="global",
            arn=self.arn,
            create_date=self.create_date.isoformat() if self.create_date else None,
            valid_until=(self.valid_until.isoformat() if self.valid_until else None),
            tags=self.tags_flat,
            environmentid=account_node_id(self.account_id),
        )
        return AWSNode(kinds=[nk.SAML_PROVIDER], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = Permissions(
            self.arn,
            self._lookup,
            SAML_PROVIDER_PERMISSION_ACTIONS,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges
