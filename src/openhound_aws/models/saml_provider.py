from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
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
from openhound_aws.models.collection import ReadStatus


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
        normalization_status: `complete` when the metadata gives a supported SAML
            route, otherwise a `withheld_` status. A withheld provider starts no
            SAML service provider.
        issuer_entity_id: Source-exact entityID of the IdP metadata document.
        signing_certificate_fingerprints: SHA256 fingerprints of the signing
            certificates in the metadata.
        metadata_sha256: Fingerprint of the collected public metadata document.
        metadata_valid_until: The metadata `validUntil` text. Recorded, not enforced.
        signing_certificate_not_after: Latest signing certificate end date.
            Recorded, not enforced.
    """

    provider_name: str
    create_date: str | None = None
    valid_until: str | None = None
    tags: list[str] | None = None
    normalization_status: str | None = None
    issuer_entity_id: str | None = None
    signing_certificate_fingerprints: list[str] | None = None
    metadata_sha256: str | None = None
    metadata_valid_until: str | None = None
    signing_certificate_not_after: str | None = None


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
    ],
)
class SAMLProvider(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:saml-provider"

    arn: str = Field(alias="Arn")
    account_id: str | None = Field(alias="AccountId", default=None)
    create_date: datetime | None = Field(alias="CreateDate", default=None)
    valid_until: datetime | None = Field(alias="ValidUntil", default=None)
    saml_metadata_document: str | None = Field(
        alias="SAMLMetadataDocument", default=None
    )
    assertion_encryption_mode: str | None = Field(
        alias="AssertionEncryptionMode", default=None
    )
    tags: list[SAMLProviderTags] | None = Field(alias="Tags", default=None)
    normalization_status: str | None = Field(alias="NormalizationStatus", default=None)
    issuer_entity_id: str | None = Field(alias="IssuerEntityId", default=None)
    signing_certificate_fingerprints: list[str] | None = Field(
        alias="SigningCertificateFingerprints", default=None
    )
    metadata_sha256: str | None = Field(alias="MetadataSha256", default=None)
    metadata_valid_until: str | None = Field(alias="MetadataValidUntil", default=None)
    signing_certificate_not_after: str | None = Field(
        alias="SigningCertificateNotAfter", default=None
    )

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
            **self.read_status_properties,
            name=f"{self.account_id}:{self.provider_name}",
            displayname=self.provider_name,
            account_id=self.account_id,
            provider_name=self.provider_name,
            region="global",
            arn=self.arn,
            create_date=self.create_date.isoformat() if self.create_date else None,
            valid_until=(self.valid_until.isoformat() if self.valid_until else None),
            tags=self.tags_flat,
            environmentid=account_node_id(self.account_id),
            normalization_status=self.normalization_status,
            issuer_entity_id=self.issuer_entity_id,
            signing_certificate_fingerprints=self.signing_certificate_fingerprints,
            metadata_sha256=self.metadata_sha256,
            metadata_valid_until=self.metadata_valid_until,
            signing_certificate_not_after=self.signing_certificate_not_after,
        )
        return AWSNode(kinds=[nk.SAML_PROVIDER], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield from account_contains(self.as_node)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
