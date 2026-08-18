from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Self

from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    empty_condition_evidence,
)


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
    """Permission approved by IAM, boundary, SCP, and RCP evaluation."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None
    resource_type: str
    resource_has_policy: bool
    condition_evidence: ConditionEvidence = field(
        default_factory=empty_condition_evidence
    )
    allow_sources: tuple[str, ...] = ()

    @classmethod
    def from_lookup_row(cls, row: Self | tuple[Any, ...]) -> Self:
        """Deserialize a permission lookup row for evaluator use."""
        if isinstance(row, tuple):
            return cls(
                principal_arn=row[0],
                principal_account_id=row[1],
                action=row[2],
                resource_arn=row[3],
                resource_account_id=row[4],
                resource_type=row[5],
                resource_has_policy=row[6],
                condition_evidence=ConditionEvidence.from_json(row[7]),
            )
        return row


@dataclass(frozen=True, slots=True)
class EvaluatedPermission:
    """Permission accepted after any resource-specific authorization checks."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str | None
    resource_type: str
    condition_evidence: ConditionEvidence = field(
        default_factory=empty_condition_evidence
    )
    allow_sources: tuple[str, ...] = ()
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
            allow_sources=permission.allow_sources,
        )

    @classmethod
    def from_identity_final_lookup_row(
        cls,
        row: Self | tuple[Any, ...],
    ) -> Self:
        """Deserialize a DuckDB permission fact that needs no further evaluation."""
        if isinstance(row, tuple):
            return cls(
                principal_arn=row[0],
                principal_account_id=row[1],
                action=row[2],
                resource_arn=row[3],
                resource_account_id=row[4],
                resource_type=row[5],
                condition_evidence=ConditionEvidence.from_json(row[7]),
            )
        return row


@dataclass(frozen=True, slots=True)
class ResourcePolicyStatementRow:
    """Resource-owned policy statement used by Python evaluation."""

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
    policy_version: str | None = None

    @classmethod
    def from_lookup_row(cls, row: Self | tuple[Any, ...]) -> Self:
        """Deserialize a resource-policy lookup row for evaluator use."""
        return cls(*row) if isinstance(row, tuple) else row


@dataclass(frozen=True, slots=True)
class S3PermissionCandidateRow:
    """S3 authorization source expanded by DuckDB for Python evaluation."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str
    resource_type: str
    authorization_source: str
    statement_id: str | None
    condition: str | None
    boundary_mode: str | None
    conditions: str
    evaluation_arn: str
    policy_resource_arn: str
    resource_has_policy: bool
    evaluation_complete: bool = False
    contains_policy_variables: bool = False
    requires_resource_context: bool = False
    requires_condition_evaluation: bool = False

    @classmethod
    def from_lookup_row(cls, row: Self | tuple[Any, ...]) -> Self:
        """Deserialize an S3 candidate lookup row for evaluator use."""
        return cls(*row) if isinstance(row, tuple) else row


@dataclass(frozen=True, slots=True)
class EvaluatedIdentityRoute:
    """One allowed native identity route before graph-target consolidation."""

    principal_arn: str
    principal_account_id: str
    action: str
    evaluation_arn: str
    evaluation_account_id: str | None
    evaluation_resource_type: str
    output_arn: str
    output_account_id: str | None
    output_resource_type: str
    resource_has_policy: bool
    condition_evidence: ConditionEvidence


@dataclass(frozen=True, slots=True)
class AccountIdentityPermissionRows:
    """Consolidated native identity rows shared by one account's edge families."""

    identity_final: tuple[tuple, ...]
    principal: tuple[tuple, ...]
    eks: tuple[tuple, ...]
    role: tuple[tuple, ...]
    kms: tuple[tuple, ...]
    lambda_: tuple[tuple, ...]
    ec2: tuple[tuple, ...]
    ssm: tuple[tuple, ...]
    s3: tuple[S3PermissionCandidateRow, ...]
    all: tuple[tuple, ...] = ()


@dataclass(frozen=True, slots=True)
class S3ObjectPermissionRequestRow:
    """Principal/action request routed to one bucket's bounded object inventory."""

    principal_arn: str
    principal_account_id: str
    action: str

    @classmethod
    def from_lookup_row(cls, row: Self | tuple[Any, ...]) -> Self:
        """Deserialize one compact exact-object authorization request."""
        return cls(*row) if isinstance(row, tuple) else row


@dataclass(frozen=True, slots=True)
class S3ConversionPartition:
    """One bounded bucket partition loaded by account during conversion."""

    account_id: str
    bucket_arn: str
    partition_id: int
    object_ownership: str | None
    ignore_public_acls: bool
    restrict_public_buckets: bool
    resource_tags: str
    resource_tags_known: bool
    policy_is_public: bool | None
    candidates: tuple[S3PermissionCandidateRow, ...]
    statements: tuple[ResourcePolicyStatementRow, ...]
    object_requests: tuple[S3ObjectPermissionRequestRow, ...]
    object_arns: tuple[str, ...]

    @classmethod
    def from_lookup_row(cls, row: tuple[Any, ...]) -> Self:
        """Deserialize nested DuckDB structs without retaining Arrow objects."""
        return cls(
            account_id=row[0],
            bucket_arn=row[1],
            partition_id=row[2],
            object_ownership=row[3],
            ignore_public_acls=row[4],
            restrict_public_buckets=row[5],
            resource_tags=row[6],
            resource_tags_known=row[7],
            policy_is_public=row[8],
            candidates=tuple(
                S3PermissionCandidateRow(**candidate)
                for candidate in row[9] or ()
            ),
            statements=tuple(
                ResourcePolicyStatementRow(**statement)
                for statement in row[10] or ()
            ),
            object_requests=tuple(
                S3ObjectPermissionRequestRow(**request)
                for request in row[11] or ()
            ),
            object_arns=tuple(row[12] or ()),
        )


@dataclass(frozen=True, slots=True)
class DirectGrantPermissionRow:
    """Direct authorization request finalized by the DuckDB policy ceilings."""

    principal_arn: str
    principal_account_id: str
    action: str
    resource_arn: str
    resource_account_id: str
    resource_type: str
    authorization_source: str
    boundary_mode: str
    conditions: str
    evaluation_arn: str
    policy_resource_arn: str
    resource_has_policy: bool
    requires_python_evaluation: bool = False
    contains_policy_variables: bool = False

    @classmethod
    def from_lookup_row(cls, row: Self | tuple[Any, ...]) -> Self:
        """Deserialize a SQL-final direct-grant lookup row."""
        return cls(*row) if isinstance(row, tuple) else row

    def as_evaluated_permission(self) -> EvaluatedPermission:
        """Project the SQL-final request to its graph-facing permission fact."""
        return EvaluatedPermission(
            principal_arn=self.principal_arn,
            principal_account_id=self.principal_account_id,
            action=self.action,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
            resource_type=self.resource_type,
            condition_evidence=ConditionEvidence.from_json(self.conditions),
        )


@dataclass(frozen=True, slots=True)
class ConstraintPolicyStatementRow:
    """Generic boundary or organization-policy statement lookup row."""

    statement_id: str
    evaluation_type: str
    evaluation_scope: str
    policy_identifier: str
    statement_json: str
    condition: str | None
    policy_version: str | None = None


@dataclass(frozen=True, slots=True)
class PrincipalConstraintInput:
    """Batched principal context and statements for concrete reevaluation."""

    principal_arn: str
    condition_values: (
        tuple[
            str | None,
            str | None,
            str | None,
            str | None,
            str,
            bool,
            str | None,
            str | None,
        ]
        | None
    )
    has_boundary: bool
    statements: tuple[ConstraintPolicyStatementRow, ...]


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
    condition_evidence: ConditionEvidence = field(
        default_factory=empty_condition_evidence
    )
    allow_sources: tuple[str, ...] = ()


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
    condition_evidence: ConditionEvidence = field(
        default_factory=empty_condition_evidence
    )
    allow_sources: tuple[str, ...] = ()
    composed: bool = False
    traversable: bool = False

    # These are optional and are only used when the PassRole is active
    services: str = ""
    services_via_trust_rewrite: str = ""
    has_trust_rewrite_path: bool = False
