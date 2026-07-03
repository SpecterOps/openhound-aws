from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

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
from openhound_aws.models.iam import ResourcePolicy, ResourcePolicyResponse


class KMSKeyMetadata(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    key_id: str = Field(alias="KeyId")
    arn: str = Field(alias="Arn")
    key_state: str | None = Field(alias="KeyState", default=None)
    key_manager: str | None = Field(alias="KeyManager", default=None)
    key_spec: str | None = Field(alias="KeySpec", default=None)
    key_usage: str | None = Field(alias="KeyUsage", default=None)
    origin: str | None = Field(alias="Origin", default=None)
    description: str | None = Field(alias="Description", default=None)
    creation_date: datetime | None = Field(alias="CreationDate", default=None)
    enabled: bool | None = Field(alias="Enabled", default=None)
    multi_region: bool | None = Field(alias="MultiRegion", default=None)


@dataclass
class KMSKeyProperties(NodeProperties):
    """Properties for the KMS key node.

    Attributes:
        key_id: Native KMS key identifier.
        key_state: Current KMS key state.
        key_manager: KMS key manager, such as CUSTOMER or AWS.
        key_spec: KMS key spec.
        key_usage: KMS key usage.
        origin: Origin of key material.
        description: KMS key description.
        enabled: Whether the key is enabled.
        multi_region: Whether the key is multi-region.
        aliases: Aliases associated with the key.
    """

    key_id: str
    key_state: str | None = None
    key_manager: str | None = None
    key_spec: str | None = None
    key_usage: str | None = None
    origin: str | None = None
    description: str | None = None
    enabled: bool | None = None
    multi_region: bool | None = None
    aliases: list[dict[str, Any]] | None = None


@app.asset(
    description="AWS KMS key asset, returns a node representing a KMS key.",
    node=NodeDef(
        kind=nk.KMS_KEY,
        properties=KMSKeyProperties,
        description="AWS KMS key node",
        icon="key",
        color="#A78BFA",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.KMS_KEY,
            kind=ek.CONTAINS,
            description="AWS account contains KMS key",
        )
    ],
)
class KMSKey(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}


    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    record_arn: str | None = Field(alias="Arn", default=None)
    key_metadata: KMSKeyMetadata = Field(alias="KeyMetadata")
    aliases: list[dict[str, Any]] | None = Field(alias="Aliases", default=None)

    @property
    def arn(self) -> str:
        return self.key_metadata.arn or self.record_arn or ""

    @property
    def display_name(self) -> str:
        for alias in self.aliases or []:
            alias_name = alias.get("AliasName")
            if alias_name:
                return alias_name
        return self.key_metadata.key_id

    @property
    def as_node(self) -> AWSNode:
        properties = KMSKeyProperties(
            name=self.display_name,
            displayname=self.display_name,
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=(
                self.key_metadata.creation_date.isoformat()
                if self.key_metadata.creation_date
                else None
            ),
            key_id=self.key_metadata.key_id,
            key_state=self.key_metadata.key_state,
            key_manager=self.key_metadata.key_manager,
            key_spec=self.key_metadata.key_spec,
            key_usage=self.key_metadata.key_usage,
            origin=self.key_metadata.origin,
            description=self.key_metadata.description,
            enabled=self.key_metadata.enabled,
            multi_region=self.key_metadata.multi_region,
            aliases=self.aliases,
        )
        return AWSNode(kinds=[nk.KMS_KEY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)


class KMSSupportAsset(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    key_arn: str = Field(alias="KeyArn")
    key_id: str = Field(alias="KeyId")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()


@app.asset(
    description="AWS KMS key policy support asset, collected for future KMS lookup and edge preprocessing.",
)
class KMSKeyPolicy(KMSSupportAsset):
    key_policy: ResourcePolicyResponse | None = Field(
        alias="KeyPolicy", default=None
    )

    @property
    def resource_policy(self) -> ResourcePolicy | None:
        if not self.key_policy:
            return None
        return self.key_policy.policy


@app.asset(
    description="AWS KMS key grant support asset, collected for future KMS lookup and edge preprocessing.",
)
class KMSKeyGrant(KMSSupportAsset):
    grant: dict[str, Any] = Field(alias="Grant")


@app.asset(
    description="AWS KMS key tag support asset, collected for future KMS lookup and edge preprocessing.",
)
class KMSKeyTag(KMSSupportAsset):
    tag: dict[str, Any] = Field(alias="Tag")


@app.asset(
    description="AWS KMS key rotation status support asset, collected for future KMS lookup and edge preprocessing.",
)
class KMSKeyRotationStatus(KMSSupportAsset):
    key_rotation_status: dict[str, Any] | None = Field(
        alias="KeyRotationStatus", default=None
    )
