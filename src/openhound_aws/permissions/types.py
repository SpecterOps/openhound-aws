from dataclasses import dataclass, field
from enum import StrEnum

from openhound_aws.permissions.evidence import ConditionEvidence


@dataclass(frozen=True)
class MetaEdgeDefinition:
    """BloodHound composite edge requiring multiple primitive permissions."""

    kind: str
    resource_type: str
    constituents: frozenset[str]
    traversable: bool = False

    def __post_init__(self) -> None:
        """Reject semantic aliases that do not represent a composite path."""
        if len(self.constituents) < 2:
            raise ValueError("meta edges require at least two constituent edge kinds")


@dataclass(frozen=True, slots=True)
class ProvisionalPermission:
    """Permission approved by the generic policy evaluator, ie. principal policies, permission boundaries, SCP's and RCPs"""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None
    resource_type: str
    resource_has_policy: bool
    condition_evidence: ConditionEvidence = field(default_factory=ConditionEvidence)


@dataclass(frozen=True, slots=True)
class EvaluatedPermission:
    """Permission accepted after any resource-specific authorization checks."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None
    resource_type: str
    condition_evidence: ConditionEvidence = field(default_factory=ConditionEvidence)
    composed: bool = False
    traversable: bool = False

    @classmethod
    def from_provisional(
        cls,
        permission: ProvisionalPermission,
    ) -> "EvaluatedPermission":
        return cls(
            principal_arn=permission.principal_arn,
            principal_account_id=permission.principal_account_id,
            action=permission.action,
            resource_arn=permission.resource_arn,
            resource_account_id=permission.resource_account_id,
            resource_type=permission.resource_type,
            condition_evidence=permission.condition_evidence,
        )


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
    condition_evidence: ConditionEvidence = field(default_factory=ConditionEvidence)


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
    condition_evidence: ConditionEvidence = field(default_factory=ConditionEvidence)
    composed: bool = False
    traversable: bool = False
    services: str = ""
    services_via_trust_rewrite: str = ""
    has_trust_rewrite_path: bool = False
