from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
    S3PermissionCandidateRow,
)
from openhound_aws.statements import parse_statement

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

S3_BUCKET_PERMISSION_ACTIONS = actions_for_resource_type("s3:bucket") | {"s3:PutObject"}
S3_OBJECT_PERMISSION_ACTIONS = actions_for_resource_type("s3:object")
S3_ACL_PERMISSION_ACTIONS = {
    "READ": frozenset({"s3:ListBucket"}),
    "WRITE": frozenset({"s3:PutObject"}),
    "READ_ACP": frozenset({"s3:GetBucketAcl"}),
    "WRITE_ACP": frozenset({"s3:PutBucketAcl"}),
    "FULL_CONTROL": frozenset(
        {
            "s3:ListBucket",
            "s3:PutObject",
            "s3:GetBucketAcl",
            "s3:PutBucketAcl",
        }
    ),
}


def has_modeled_public_acl(acl: dict | None) -> bool:
    """Return whether a collected ACL can produce one of the modeled grants."""
    if not isinstance(acl, dict):
        return False

    for grant in acl.get("Grants", ()):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") != "Group":
            continue
        if grantee.get("URI", "").rsplit("/", 1)[-1] not in {
            "AllUsers",
            "AuthenticatedUsers",
        }:
            continue
        if grant.get("Permission") in S3_ACL_PERMISSION_ACTIONS:
            return True
    return False


@dataclass(frozen=True, slots=True)
class S3AuthorizationContext:
    object_ownership: str | None = None
    ignore_public_acls: bool = False
    restrict_public_buckets: bool = False


@dataclass(frozen=True, slots=True)
class S3PermissionTarget:
    action: str
    evaluation_arn: str
    edge_arn: str
    account_id: str
    resource_type: str

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
    ) -> PermissionRequest:
        """Build the S3 authorization request against the policy-matching ARN."""
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.evaluation_arn,
            resource_account_id=self.account_id,
        )

    def permission(
        self,
        principal_arn: str,
        principal_account_id: str,
        condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission:
        """Project an accepted S3 request to its collected bucket or object ARN."""
        return EvaluatedPermission(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.edge_arn,
            resource_account_id=self.account_id,
            resource_type=self.resource_type,
            condition_evidence=condition_evidence or ConditionEvidence(),
        )


class S3Permissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        *,
        policy_is_public: bool | None = None,
    ) -> None:
        """Bind S3 policy and ACL evaluation to one bucket or object."""
        super().__init__(resource_arn, resource_account_id, resource_type, lookup)
        self.policy_is_public = policy_is_public
        self._target_statement_rows: dict[
            tuple[str, str],
            tuple[ResourcePolicyStatementRow, ...],
        ] = {}
        self._wildcard_statement_rows: dict[
            tuple[str, str],
            tuple[ResourcePolicyStatementRow, ...],
        ] = {}

    @property
    def candidate_rows(self) -> Iterator[S3PermissionCandidateRow]:
        """Stream request-grain S3 authorization sources expanded by DuckDB."""
        iterator = getattr(self.lookup, "iter_s3_permission_candidates", None)
        rows = (
            iterator(self.resource_arn)
            if callable(iterator)
            else self.lookup.s3_permission_candidates(self.resource_arn)
        )
        for row in rows:
            yield S3PermissionCandidateRow.from_lookup_row(row)

    @property
    def _bucket_arn(self) -> str:
        """Return the bucket ARN that owns policy for this S3 target."""
        return self.resource_arn.split("/", 1)[0]

    @property
    def statement_resource_arn(self) -> str:
        """Read object authorization statements from the parent bucket policy."""
        return self._bucket_arn

    @cached_property
    def auth_context(self) -> S3AuthorizationContext:
        """Return effective ownership and public-access controls for the bucket."""
        values = self.lookup.s3_bucket_authorization_context(
            self._bucket_arn,
            self.resource_account_id,
        )
        return (
            S3AuthorizationContext(*values)
            if values is not None
            else S3AuthorizationContext()
        )

    @cached_property
    def is_public(self) -> bool:
        """Return AWS policy-public status, with a conservative statement fallback."""
        if self.policy_is_public is not None:
            return self.policy_is_public

        # Preserve the previous conservative behavior when policy status could not
        # be collected. AWS's policy status remains authoritative when available.
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if (
                statement is not None
                and statement.is_allow
                and "*" in statement.aws_principals
            ):
                return True
        return False

    def target(self, action: str) -> S3PermissionTarget | None:
        """Resolve the S3 policy ARN and graph ARN governed by an action."""

        # If the resource type is a bucket:
        if self.resource_type == "s3:bucket":
            if action not in S3_BUCKET_PERMISSION_ACTIONS:
                return None

            # The PutObject action applies to a different ARN format, which matches the bucket arn prepended with + "/*"
            evaluation_arn = (
                f"{self.resource_arn}/*"
                if action == "s3:PutObject"
                else self.resource_arn
            )

        # If the resource type is a bucket object
        elif self.resource_type == "s3:object":
            if action not in S3_OBJECT_PERMISSION_ACTIONS:
                return None
            evaluation_arn = self.resource_arn

        else:
            return None

        return S3PermissionTarget(
            action=action,
            evaluation_arn=evaluation_arn,
            edge_arn=self.resource_arn,
            account_id=self.resource_account_id,
            resource_type=self.resource_type,
        )

    def _statements_for_target(
        self,
        target: S3PermissionTarget,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        """Select action/resource statements once for this S3 evaluator."""
        key = target.action, target.evaluation_arn
        cached = self._target_statement_rows.get(key)
        if cached is not None:
            return cached

        selected: list[ResourcePolicyStatementRow] = []
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.matches_action(target.action):
                continue
            if statement.matches_resource(target.evaluation_arn):
                selected.append(row)
        result = tuple(selected)
        self._target_statement_rows[key] = result
        return result

    def _wildcard_statements_for_target(
        self,
        target: S3PermissionTarget,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        key = target.action, target.evaluation_arn
        cached = self._wildcard_statement_rows.get(key)
        if cached is not None:
            return cached

        selected: list[ResourcePolicyStatementRow] = []
        for row in self._statements_for_target(target):
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if statement.is_deny:
                selected.append(row)
            elif statement.is_allow and (
                "*" in statement.aws_principals
                or statement.not_principal is not None
            ):
                selected.append(row)
        result = tuple(selected)
        self._wildcard_statement_rows[key] = result
        return result

    def identity_permission(
        self, permission: ProvisionalPermission, target: S3PermissionTarget
    ) -> EvaluatedPermission | None:
        """Evaluate an IAM-approved S3 request against applicable bucket policy.

        A same-account request with no bucket policy needs no additional Allow or
        Deny evaluation. Cross-account requests always require a bucket-policy
        Allow, while same-account requests with a policy still evaluate its
        explicit Denies.
        """
        same_account = permission.principal_account_id == target.account_id
        if not permission.resource_has_policy:
            if not same_account:
                return None
            return target.permission(
                permission.principal_arn,
                permission.principal_account_id,
                permission.condition_evidence,
            )

        if (
            not same_account
            and self.auth_context.restrict_public_buckets
            and self.is_public
        ):
            return None

        decision = self.evaluate_resource_policy(
            target.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=not same_account,
            statements=self._statements_for_target(target),
        )
        if not decision.allowed:
            return None

        return target.permission(
            permission.principal_arn,
            permission.principal_account_id,
            permission.condition_evidence.require(
                decision.condition_evidence,
            ),
        )

    def independent_source_permission(
        self,
        target: S3PermissionTarget,
        principal_arn: str,
        principal_account_id: str,
        *,
        boundary_mode: BoundaryMode,
        require_policy_allow: bool,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
    ) -> EvaluatedPermission | None:
        """Apply generic AWS ceilings to an S3 policy or ACL grant."""
        decision = self.evaluate_direct_grant(
            target.request(principal_arn, principal_account_id),
            boundary_mode,
            require_policy_allow=require_policy_allow,
            statements=statements,
        )
        if not decision.allowed:
            return None
        return target.permission(
            principal_arn,
            principal_account_id,
            decision.condition_evidence,
        )

    @staticmethod
    def _candidate_target(row: S3PermissionCandidateRow) -> S3PermissionTarget:
        """Build the policy and graph target materialized for an S3 candidate."""
        return S3PermissionTarget(
            action=row.action,
            evaluation_arn=row.evaluation_arn,
            edge_arn=row.resource_arn,
            account_id=row.resource_account_id,
            resource_type=row.resource_type,
        )

    def _evaluate_candidate(
        self,
        row: S3PermissionCandidateRow,
    ) -> EvaluatedPermission | None:
        """Apply the existing authorization path for one materialized source."""
        target = self._candidate_target(row)

        if row.evaluation_complete:
            if (
                row.authorization_source == "s3_acl"
                and row.principal_account_id != row.resource_account_id
                and self.auth_context.restrict_public_buckets
                and self.is_public
            ):
                return None
            return target.permission(
                row.principal_arn,
                row.principal_account_id,
                ConditionEvidence.from_json(row.conditions),
            )

        if row.authorization_source == "identity":
            return self.identity_permission(
                ProvisionalPermission(
                    principal_arn=row.principal_arn,
                    principal_account_id=row.principal_account_id,
                    action=row.action,
                    resource_arn=row.resource_arn,
                    resource_account_id=row.resource_account_id,
                    resource_type=row.resource_type,
                    resource_has_policy=row.resource_has_policy,
                    condition_evidence=ConditionEvidence.from_json(row.conditions),
                ),
                target,
            )

        if row.authorization_source == "s3_acl":
            if (
                row.principal_account_id != row.resource_account_id
                and self.auth_context.restrict_public_buckets
                and self.is_public
            ):
                return None
            return self.independent_source_permission(
                target,
                row.principal_arn,
                row.principal_account_id,
                boundary_mode=BoundaryMode.DENY_ONLY,
                require_policy_allow=False,
            )

        if row.authorization_source == "resource_policy_exact":
            statements = self._statements_for_target(target)
        elif row.authorization_source == "resource_policy_wildcard":
            statements = self._wildcard_statements_for_target(target)
        else:
            return None

        if row.boundary_mode is None:
            return None
        return self.independent_source_permission(
            target,
            row.principal_arn,
            row.principal_account_id,
            boundary_mode=BoundaryMode(row.boundary_mode),
            require_policy_allow=True,
            statements=statements,
        )

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Finalize compact identity requests and consume SQL-final direct grants."""
        for row in self.candidate_rows:
            permission = self._evaluate_candidate(row)
            if permission is not None:
                yield permission
