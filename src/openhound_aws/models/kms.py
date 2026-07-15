import json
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
from openhound_aws.models.iam import ResourcePolicy
from openhound_aws.permission_edges import PermissionEvaluationContext


VIA_SERVICE_PRESENCE_OPERATORS = frozenset(
    {
        "ArnEquals",
        "ArnLike",
        "StringEquals",
        "StringEqualsIgnoreCase",
        "StringLike",
    }
)


class KMSKeyMetadata(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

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


class KMSTag(BaseModel):
    tag_key: str | None = Field(alias="TagKey")
    tag_value: str | None = Field(alias="TagValue")


@dataclass
class KMSKeyProperties(NodeProperties):
    """Properties for the KMS key node.

    Attributes:
        key_id: Native KMS key identifier.
        creation_date: Timestamp when the key was created.
        key_state: Current KMS key state.
        key_manager: KMS key manager, such as CUSTOMER or AWS.
        key_spec: KMS key spec.
        key_usage: KMS key usage.
        origin: Origin of key material.
        description: KMS key description.
        enabled: Whether the key is enabled.
        multi_region: Whether the key is multi-region.
        aliases: Aliases associated with the key.
        key_policy: JSON-encoded KMS key policy.
        grants: JSON-encoded KMS grants associated with the key.
        tags: KMS tags formatted as `key=value` strings.
        key_rotation_enabled: Whether automatic key rotation is enabled.
    """

    key_id: str
    creation_date: str | None = None
    key_state: str | None = None
    key_manager: str | None = None
    key_spec: str | None = None
    key_usage: str | None = None
    origin: str | None = None
    description: str | None = None
    enabled: bool | None = None
    multi_region: bool | None = None
    aliases: str | None = None
    key_policy: str | None = None
    grants: str | None = None
    tags: list[str] | None = None
    key_rotation_enabled: bool | None = None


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
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "kms"
    resource_type: ClassVar[str] = "kms:key"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    record_arn: str | None = Field(alias="Arn", default=None)
    key_metadata: KMSKeyMetadata = Field(alias="KeyMetadata")
    aliases: list[dict[str, Any]] | None = Field(alias="Aliases", default=None)
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)

    grants: list[dict] = Field(alias="Grants", default_factory=list)
    tags: list[KMSTag] = Field(alias="Tags", default_factory=list)
    key_rotation_status: bool | None = Field(alias="KeyRotationStatus", default=None)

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
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None

        return [f"{tag.tag_key}={tag.tag_value}" for tag in self.tags]

    @staticmethod
    def evaluate_permissions(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        for permission in context.permissions_by_kind.values():
            if permission.edge_kind and KMSKey._requires_via_service(
                permission.conditions
            ):
                context.consumed.add(permission.edge_kind)
        return iter(())

    @staticmethod
    def _requires_via_service(conditions: str) -> bool:
        if not conditions:
            return False
        try:
            scopes = json.loads(conditions)
        except (json.JSONDecodeError, TypeError):
            return False
        if not isinstance(scopes, list):
            return False

        for scope in scopes:
            alternatives = (
                scope.get("alternatives") if isinstance(scope, dict) else None
            )
            if alternatives and all(
                KMSKey._alternative_requires_via_service(alternative)
                for alternative in alternatives
            ):
                return True
        return False

    @staticmethod
    def _alternative_requires_via_service(alternative: object) -> bool:
        if not isinstance(alternative, dict):
            return False
        condition = alternative.get("condition")
        if not isinstance(condition, dict):
            return False

        for operator, entries in condition.items():
            if not isinstance(operator, str) or not isinstance(entries, dict):
                continue
            base_operator = operator.rsplit(":", 1)[-1]
            if operator.startswith("ForAllValues:") or base_operator.endswith(
                "IfExists"
            ):
                continue
            if base_operator not in VIA_SERVICE_PRESENCE_OPERATORS:
                continue
            if any(
                isinstance(key, str) and key.casefold() == "kms:viaservice"
                for key in entries
            ):
                return True
        return False

    @property
    def as_node(self) -> AWSNode:
        properties = KMSKeyProperties(
            name=self.display_name,
            displayname=self.display_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            creation_date=(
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
            aliases=(json.dumps(self.aliases) if self.aliases else None),
            key_policy=self.policy.model_dump_json(by_alias=True, exclude_none=True)
            if self.policy
            else None,
            grants=(json.dumps(self.grants) if self.grants else None),
            tags=self.tags_flat,
            key_rotation_enabled=self.key_rotation_status,
        )
        return AWSNode(kinds=[nk.KMS_KEY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
