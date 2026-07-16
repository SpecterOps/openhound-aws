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
from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND
from openhound_aws.main import app
from openhound_aws.models.iam import ResourcePolicy
from openhound_aws.permissions import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ResourcePolicyStatementRow,
    evaluate_direct_grant_constraints,
    evaluate_resource_policy_statements,
    exact_resource_policy_principals,
    finalize_permission_candidates,
    merge_condition_evidence,
    permission_edge,
    permission_edge_definitions,
    primitive_edge_candidate,
)

KMS_PERMISSION_ACTIONS = frozenset(
    {
        "kms:CreateGrant",
        "kms:Decrypt",
        "kms:DisableKey",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
KMS_CUSTOMER_MANAGED_ACTIONS = frozenset(
    {
        "kms:DisableKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
KMS_GRANT_OPERATION_ACTIONS = {
    "CreateGrant": "kms:CreateGrant",
    "Decrypt": "kms:Decrypt",
    "Encrypt": "kms:Encrypt",
    "GenerateDataKey": "kms:GenerateDataKey",
}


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
        ),
        *permission_edge_definitions("kms:key", KMS_PERMISSION_ACTIONS),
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

    def _supports_permission_action(self, action: str) -> bool:
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        return not (
            self.key_metadata.key_manager == "AWS"
            and action in KMS_CUSTOMER_MANAGED_ACTIONS
        )

    def _resource_policy_statement_rows(
        self,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        return tuple(
            row
            for row in self._lookup.resource_policy_statements(self.arn)
            if row.policy_eval_type == "resource"
            and row.resource_type == self.resource_type
        )

    def _permission_request(
        self,
        principal_arn: str,
        principal_account_id: str,
        action: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=action,
            resource_arn=self.arn,
            resource_account_id=self.account_id,
        )

    def _identity_permission_candidates(
        self,
        statements: tuple[ResourcePolicyStatementRow, ...],
    ) -> Iterator[PermissionEdgeCandidate]:
        for permission in self._lookup.permissions_for_resource(self.arn):
            if not self._supports_permission_action(permission.action):
                continue
            decision = evaluate_resource_policy_statements(
                self._lookup,
                statements,
                self._permission_request(
                    permission.principal_arn,
                    permission.principal_account_id,
                    permission.action,
                ),
                require_allow=True,
            )
            if not decision.allowed:
                continue
            candidate = primitive_edge_candidate(permission)
            if candidate is None:
                continue
            yield PermissionEdgeCandidate(
                principal_arn=candidate.principal_arn,
                resource_arn=candidate.resource_arn,
                resource_type=candidate.resource_type,
                kind=candidate.kind,
                conditions=merge_condition_evidence(
                    candidate.conditions,
                    decision.conditions,
                ),
            )

    def _direct_key_policy_candidates(
        self,
        statements: tuple[ResourcePolicyStatementRow, ...],
    ) -> Iterator[PermissionEdgeCandidate]:
        for action in sorted(KMS_PERMISSION_ACTIONS):
            if not self._supports_permission_action(action):
                continue
            for principal_arn in exact_resource_policy_principals(
                statements,
                action,
                self.arn,
            ):
                principal_values = self._lookup.principal_condition_values(
                    principal_arn
                )
                principal_account_id = (
                    principal_values[0] if principal_values else None
                )
                if principal_account_id != self.account_id:
                    continue

                request = self._permission_request(
                    principal_arn,
                    principal_account_id,
                    action,
                )
                candidate = self._direct_source_candidate(
                    statements,
                    request,
                    boundary_mode=(
                        BoundaryMode.REQUIRE_ALLOW
                        if ":role/" in principal_arn
                        else BoundaryMode.DENY_ONLY
                    ),
                    require_key_policy_allow=True,
                )
                if candidate is not None:
                    yield candidate

    def _direct_source_candidate(
        self,
        statements: tuple[ResourcePolicyStatementRow, ...],
        request: PermissionRequest,
        *,
        boundary_mode: BoundaryMode,
        require_key_policy_allow: bool,
        source_conditions: str = "",
    ) -> PermissionEdgeCandidate | None:
        policy_decision = evaluate_resource_policy_statements(
            self._lookup,
            statements,
            request,
            require_allow=require_key_policy_allow,
        )
        if not policy_decision.allowed:
            return None
        constraint_decision = evaluate_direct_grant_constraints(
            self._lookup,
            request,
            boundary_mode,
        )
        if not constraint_decision.allowed:
            return None
        return self._request_candidate(
            request,
            merge_condition_evidence(
                source_conditions,
                policy_decision.conditions,
                constraint_decision.conditions,
            ),
        )

    def _request_candidate(
        self,
        request: PermissionRequest,
        conditions: str,
    ) -> PermissionEdgeCandidate | None:
        kind = ACTION_TO_EDGE_KIND.get(request.action)
        if kind is None:
            return None
        return PermissionEdgeCandidate(
            principal_arn=request.principal_arn,
            resource_arn=request.resource_arn,
            resource_type=self.resource_type,
            kind=kind,
            conditions=conditions,
        )

    def _grant_condition_evidence(self, grant: dict) -> str:
        constraints = grant.get("Constraints")
        if not constraints:
            return ""
        return json.dumps(
            [
                {
                    "evaluation_type": "kms_grant",
                    "evaluation_scope": self.arn,
                    "statement_id": grant.get("GrantId"),
                    "condition": constraints,
                    "resolution": "unknown",
                    "defaulted": True,
                }
            ],
            default=str,
        )

    def _grant_permission_candidates(
        self,
        statements: tuple[ResourcePolicyStatementRow, ...],
    ) -> Iterator[PermissionEdgeCandidate]:
        for grant in self.grants:
            principal_arn = grant.get("GranteePrincipal")
            if not isinstance(principal_arn, str):
                continue
            principal_values = self._lookup.principal_condition_values(
                principal_arn
            )
            principal_account_id = (
                principal_values[0] if principal_values else None
            )
            if principal_account_id is None:
                continue

            for operation in grant.get("Operations", []):
                action = KMS_GRANT_OPERATION_ACTIONS.get(operation)
                if action is None or not self._supports_permission_action(action):
                    continue
                request = self._permission_request(
                    principal_arn,
                    principal_account_id,
                    action,
                )
                candidate = self._direct_source_candidate(
                    statements,
                    request,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_key_policy_allow=False,
                    source_conditions=self._grant_condition_evidence(grant),
                )
                if candidate is not None:
                    yield candidate

    def _permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        statements = self._resource_policy_statement_rows()
        for source_candidates in (
            self._identity_permission_candidates(statements),
            self._direct_key_policy_candidates(statements),
            self._grant_permission_candidates(statements),
        ):
            yield from source_candidates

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
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        for candidate in finalize_permission_candidates(
            self._permission_candidates()
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges
