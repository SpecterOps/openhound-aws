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
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)

OIDC_PROVIDER_PERMISSION_ACTIONS = frozenset(
    {
        "iam:AddClientIDToOpenIDConnectProvider",
        "iam:DeleteOpenIDConnectProvider",
        "iam:RemoveClientIDFromOpenIDConnectProvider",
        "iam:UpdateOpenIDConnectProviderThumbprint",
    }
)


class OIDCProviderTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


@dataclass
class OIDCProviderProperties(NodeProperties):
    """Properties for the AWS OIDC provider node.

    Attributes:
        create_date: Timestamp when the provider was created.
        url: The OIDC issuer URL or host path configured on the provider.
        client_id_list: Client IDs configured on the provider.
        thumbprint_list: Certificate thumbprints configured on the provider.
        tags: Optional IAM tags attached to the provider.
    """

    create_date: str | None = None
    url: str | None = None
    client_id_list: list[str] | None = None
    thumbprint_list: list[str] | None = None
    tags: list[str] | None = None


@app.asset(
    description="AWS OIDC provider asset, returns a node representing an IAM OIDC identity provider.",
    node=NodeDef(
        kind=nk.OIDC_PROVIDER,
        properties=OIDCProviderProperties,
        description="AWS OIDC identity provider node",
        icon="id-badge",
        color="#0EA5E9",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.OIDC_PROVIDER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM OIDC identity provider",
        ),
        *permission_edge_definitions(
            "iam:oidc-provider", OIDC_PROVIDER_PERMISSION_ACTIONS
        ),
    ],
)
class OIDCProvider(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:oidc-provider"

    arn: str = Field(alias="Arn")
    account_id: str | None = Field(alias="AccountId", default=None)
    url: str | None = Field(alias="Url", default=None)
    client_id_list: list[str] | None = Field(alias="ClientIDList", default=None)
    thumbprint_list: list[str] | None = Field(alias="ThumbprintList", default=None)
    create_date: datetime | None = Field(alias="CreateDate", default=None)
    tags: list[OIDCProviderTags] | None = Field(alias="Tags", default=None)
    uuid: str | None = Field(alias="SAMLProviderUUID", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def provider_url(self) -> str | None:
        if self.url:
            return self.url
        if ":oidc-provider/" in self.arn:
            return self.arn.split(":oidc-provider/", 1)[-1]
        return None

    @property
    def as_node(self) -> AWSNode:
        provider_url = self.provider_url
        properties = OIDCProviderProperties(
            name=provider_url or self.arn,
            displayname=provider_url or self.arn.rsplit("/", 1)[-1],
            account_id=self.account_id,
            region="global",
            arn=self.arn,
            create_date=self.create_date.isoformat() if self.create_date else None,
            url=provider_url,
            client_id_list=self.client_id_list,
            thumbprint_list=self.thumbprint_list,
            tags=self.tags_flat,
            environmentid=account_node_id(self.account_id),
        )
        return AWSNode(kinds=[nk.OIDC_PROVIDER], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = Permissions(
            self.arn,
            self._lookup,
            OIDC_PROVIDER_PERMISSION_ACTIONS,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges
