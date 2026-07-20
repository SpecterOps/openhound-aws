from dataclasses import dataclass
from enum import StrEnum


@dataclass(frozen=True)
class DerivedEdgeDefinition:
    """Derived edges, ie. aliases"""

    kind: str
    resource_type: str
    source_kind: str


@dataclass(frozen=True)
class MetaEdgeDefinition:
    """Meta edge definition, constructs a single edge based on a combination of permissions"""

    kind: str
    resource_type: str
    constituents: frozenset[str]
    traversable: bool = False


@dataclass(frozen=True, slots=True)
class ProvisionalPermission:
    """Permission approved by the generic policy layers."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None
    resource_type: str
    resource_has_policy: bool
    resource_has_conditions: bool
    conditions: str = ""


@dataclass(frozen=True, slots=True)
class ResourcePolicyStatementRow:
    """Raw resource-owned policy statement returned by DuckDB."""

    statement_id: str
    policy_eval_type: str
    policy_resource_arn: str
    resource_type: str
    resource_account_id: str | None
    statement_json: str
    effect: str
    principal_json: str | None
    condition: str | None
    has_action: bool
    has_not_action: bool
    has_resource: bool
    has_not_resource: bool


@dataclass(frozen=True, slots=True)
class ConstraintPolicyStatementRow:
    """Generic boundary or organization-policy statement lookup row."""

    statement_id: str
    evaluation_type: str
    evaluation_scope: str
    policy_identifier: str
    statement_json: str
    condition: str | None


@dataclass(frozen=True, slots=True)
class PermissionRequest:
    """Authorization request created by an independent permission source."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    conditions: str = ""


class BoundaryMode(StrEnum):
    REQUIRE_ALLOW = "require_allow"
    DENY_ONLY = "deny_only"


@dataclass(frozen=True, slots=True)
class PermissionEdgeCandidate:
    """Authorized permission ready for graph projection."""

    principal_arn: str
    resource_arn: str
    resource_type: str
    kind: str
    conditions: str = ""
    composed: bool = False
    traversable: bool = False
    services: str = ""
    services_via_trust_rewrite: str = ""
    has_trust_rewrite_path: bool = False
