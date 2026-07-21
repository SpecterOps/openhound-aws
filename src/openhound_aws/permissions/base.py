import json
from collections.abc import Collection, Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING, Literal

from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.constraints import evaluate_direct_grant_constraints
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.types import (
    AuthorizationDecision,
    BoundaryMode,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import ConditionResult, EvaluationContext, parse_statement

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


class Permissions:
    """Evaluate "simple" identity permissions and return accepted permissions."""

    def __init__(
        self,
        resource_arn: str,
        lookup: "AWSLookup",
        actions: Collection[str] | None = None,
    ) -> None:
        """Initializes a shared Permissions class that takes the (re)source ARN and the AWSLookup as input, together with the actions that are in scope for the service. These are
        defined in the permissions/catalog.py file. This class contains all the methods required to evaluate identity-based permissions, but does not evaluate resource-specific permissions. These
        are implemented seperately by a custom XPermissions class, such as S3Permissions.

        """
        self.resource_arn = resource_arn
        self.lookup = lookup
        self.actions = actions

    def _lookup_permissions(self) -> tuple[ProvisionalPermission, ...]:
        """Fetch the generic AWS policy result targeting this resource ARN. The data contains:
        a principal arn, action allowed, resource in scope and if the evaluation has a condition.
        This can be overwritten by a custom permission class."""

        return self.lookup.permissions_for_resource(self.resource_arn)

    @cached_property
    def permissions(self) -> tuple[ProvisionalPermission, ...]:
        """Return permissions already allowed by IAM, boundaries, SCPs, and RCPs."""
        return self._lookup_permissions()

    def identity_permissions(
        self,
        actions: Collection[str] | None = None,
        *,
        permissions: Iterable[ProvisionalPermission] | None = None,
    ) -> Iterator[EvaluatedPermission]:
        """Accept identity-derived permissions for ordinary same-account actions.

        Cross-account access requires a resource-based authorization path and is
        therefore excluded. Callers pass only actions that are not governed by a
        resource policy; the presence of an unrelated policy on the target does
        not change AWS authorization for those actions.
        """

        # Get all the current permissions for this resource from DuckDB
        rows = self.permissions if permissions is None else permissions

        for permission in rows:
            # Skip cross-account permissions, ie. where the principal account ID is different compared to the resource account id
            if (
                permission.resource_account_id is not None
                and permission.principal_account_id != permission.resource_account_id
            ):
                continue

            # Skip actions that are not in scope for this resource/service
            if actions is not None and permission.action not in actions:
                continue

            # So only yield permissions that are in scope, and not cross-account
            yield EvaluatedPermission.from_provisional(permission)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Apply the default AWS evaluation path for resources without policy exceptions."""
        yield from self.identity_permissions(self.actions)

    def _primitive_candidate(
        self,
        permission: EvaluatedPermission,
    ) -> PermissionEdgeCandidate | None:
        """Map one effective AWS action to its BloodHound edge definition."""

        kind = ACTION_TO_EDGE_KIND.get(permission.action)
        if kind is None:
            return None

        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=permission.resource_arn,
            resource_type=permission.resource_type,
            kind=kind,
            condition_evidence=permission.condition_evidence,
            composed=permission.composed,
            traversable=permission.traversable,
        )

    def _edge_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project accepted permissions to primitive or service-semantic edges."""
        for permission in permissions:
            # Check if the permission has a valid edge defined in our mapping
            # returns a valid PermissionEdgeCandidate if so
            candidate = self._primitive_candidate(permission)
            if candidate is not None:
                yield candidate

    def _meta_candidates(
        self,
        candidates: dict[str, PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Add BloodHound meta edges when all effective constituents exist."""
        if not candidates:
            return

        example = next(iter(candidates.values()))
        for definition in META_EDGE_DEFINITIONS:
            if definition.resource_type != example.resource_type:
                continue
            if not definition.constituents.issubset(candidates):
                continue
            constituents = [
                candidates[kind] for kind in sorted(definition.constituents)
            ]
            yield PermissionEdgeCandidate(
                principal_arn=example.principal_arn,
                resource_arn=example.resource_arn,
                resource_type=example.resource_type,
                kind=definition.kind,
                condition_evidence=require_condition_evidence(
                    candidate.condition_evidence for candidate in constituents
                ),
                composed=True,
                traversable=definition.traversable,
            )

    def _consolidate_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> dict[tuple[str, str, str], dict[str, PermissionEdgeCandidate]]:
        """Merge alternative AWS authorization sources for the same permission."""
        consolidated: dict[
            tuple[str, str, str],
            dict[str, PermissionEdgeCandidate],
        ] = {}
        for candidate in candidates:
            endpoint = (
                candidate.principal_arn,
                candidate.resource_arn,
                candidate.resource_type,
            )
            candidates_by_kind = consolidated.setdefault(endpoint, {})
            existing = candidates_by_kind.get(candidate.kind)
            if existing is None:
                candidates_by_kind[candidate.kind] = candidate
                continue

            services = {
                service.strip()
                for value in (existing.services, candidate.services)
                for service in value.split(",")
                if service.strip()
            }
            rewrite_services = {
                service.strip()
                for value in (
                    existing.services_via_trust_rewrite,
                    candidate.services_via_trust_rewrite,
                )
                for service in value.split(",")
                if service.strip()
            }
            candidates_by_kind[candidate.kind] = PermissionEdgeCandidate(
                principal_arn=candidate.principal_arn,
                resource_arn=candidate.resource_arn,
                resource_type=candidate.resource_type,
                kind=candidate.kind,
                condition_evidence=existing.condition_evidence.alternative(
                    candidate.condition_evidence
                ),
                composed=existing.composed and candidate.composed,
                traversable=existing.traversable or candidate.traversable,
                services=", ".join(sorted(services)),
                services_via_trust_rewrite=", ".join(sorted(rewrite_services)),
                has_trust_rewrite_path=(
                    existing.has_trust_rewrite_path or candidate.has_trust_rewrite_path
                ),
            )

        return consolidated

    def _finalize_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Preserve effective primitives and append their BloodHound meta edges."""

        candidates_by_endpoint = self._consolidate_candidates(candidates)

        for endpoint in sorted(candidates_by_endpoint):
            candidates_by_kind = candidates_by_endpoint[endpoint]
            for kind in sorted(candidates_by_kind):
                yield candidates_by_kind[kind]

        for endpoint in sorted(candidates_by_endpoint):
            yield from self._meta_candidates(candidates_by_endpoint[endpoint])

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Return the final graph projection of effective AWS permissions. This is a combination of both "primitive" edges and "meta" edges"""
        yield from self._finalize_candidates(
            self._edge_candidates(self._evaluate_permissions())
        )


class PrincipalPermissionScope(Permissions):
    """Evaluate the bounded permission subset looked up by principal ARN."""

    def _lookup_permissions(self) -> tuple[ProvisionalPermission, ...]:
        """Fetch only actions required by principal-wide composition checks."""
        return self.lookup.principal_evaluation_permissions(self.resource_arn)


class AccountPermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        account_id: str,
        lookup: "AWSLookup",
        actions: Collection[str] | None = None,
    ) -> None:
        super().__init__(resource_arn, lookup, actions)
        self.account_id = account_id

    def _lookup_permissions(self) -> tuple[ProvisionalPermission, ...]:
        return self.lookup.permissions_for_account(self.account_id)


class ResourcePolicyPermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type

    def principal_account_id(self, principal_arn: str) -> str | None:
        values = self.lookup.principal_condition_values(principal_arn)
        return values[0] if values else None

    def _request(
        self,
        principal_arn: str,
        principal_account_id: str,
        action: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=action,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
        )

    def _evaluated_permission(
        self,
        request: PermissionRequest,
        condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission:
        return EvaluatedPermission(
            principal_arn=request.principal_arn,
            principal_account_id=request.principal_account_id,
            action=request.action,
            resource_arn=request.resource_arn,
            resource_account_id=request.resource_account_id,
            resource_type=self.resource_type,
            condition_evidence=condition_evidence or ConditionEvidence.empty(),
        )

    @staticmethod
    def _evaluated_provisional(
        permission: ProvisionalPermission,
        condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission:
        return EvaluatedPermission(
            principal_arn=permission.principal_arn,
            principal_account_id=permission.principal_account_id,
            action=permission.action,
            resource_arn=permission.resource_arn,
            resource_account_id=permission.resource_account_id,
            resource_type=permission.resource_type,
            condition_evidence=permission.condition_evidence.require(
                condition_evidence or ConditionEvidence.empty()
            ),
        )

    @property
    def statement_resource_arn(self) -> str:
        return self.resource_arn

    @cached_property
    def statements(self) -> tuple[ResourcePolicyStatementRow, ...]:
        return self.lookup.resource_policy_statements(self.statement_resource_arn)

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        return EvaluationContext.from_principal(
            self.lookup,
            request.principal_arn,
        ).with_resource_account(self.lookup, request.resource_account_id)

    def evaluate_resource_policy(
        self,
        request: PermissionRequest,
        *,
        require_allow: bool,
        context: EvaluationContext | None = None,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
    ) -> AuthorizationDecision:
        """Evaluate this resource's policy for one principal request."""

        if context is None:
            context = self._evaluation_context(request)

        has_unconditional_allow = not require_allow
        required_evidence: list[ConditionEvidence] = []
        allow_alternatives: list[ConditionEvidence] = []
        rows = self.statements if statements is None else statements

        for row in rows:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.matches_principal(request.principal_arn):
                continue
            if not statement.matches_action(request.action):
                continue
            if not statement.matches_resource(request.resource_arn):
                continue

            condition_result = statement.evaluate_conditions(context)
            if statement.is_deny:
                if condition_result == ConditionResult.TRUE:
                    return AuthorizationDecision(allowed=False)
                if condition_result == ConditionResult.UNKNOWN:
                    required_evidence.append(self._condition_evidence(row, "Deny"))
                continue

            if not statement.is_allow:
                continue
            if condition_result == ConditionResult.TRUE:
                has_unconditional_allow = True
            elif condition_result == ConditionResult.UNKNOWN and require_allow:
                allow_alternatives.append(self._condition_evidence(row, "Allow"))

        evidence = require_condition_evidence(required_evidence)
        if not has_unconditional_allow and allow_alternatives:
            evidence = evidence.require(
                alternative_condition_evidence(allow_alternatives)
            )

        return AuthorizationDecision(
            allowed=has_unconditional_allow or bool(allow_alternatives),
            condition_evidence=evidence,
        )

    @staticmethod
    def _condition_evidence(
        row: ResourcePolicyStatementRow,
        effect: Literal["Allow", "Deny"],
    ) -> ConditionEvidence:
        try:
            condition: object = json.loads(row.condition) if row.condition else None
        except json.JSONDecodeError:
            condition = row.condition
        return ConditionEvidence.from_scope(
            evaluation_type=row.policy_eval_type,
            evaluation_scope=row.policy_resource_arn,
            statement_id=row.statement_id,
            condition=condition,
            effect=effect,
        )

    def evaluate_direct_grant(
        self,
        request: PermissionRequest,
        boundary_mode: BoundaryMode,
        *,
        require_policy_allow: bool = True,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
    ) -> AuthorizationDecision:
        context = self._evaluation_context(request)
        policy_decision = self.evaluate_resource_policy(
            request,
            require_allow=require_policy_allow,
            context=context,
            statements=statements,
        )
        if not policy_decision.allowed:
            return policy_decision

        constraint_decision = evaluate_direct_grant_constraints(
            self.lookup,
            request,
            boundary_mode,
            context=context,
        )
        if not constraint_decision.allowed:
            return constraint_decision
        return AuthorizationDecision(
            allowed=True,
            condition_evidence=policy_decision.condition_evidence.require(
                constraint_decision.condition_evidence
            ),
        )

    def exact_principals(
        self,
        action: str,
    ) -> tuple[str, ...]:
        principals: set[str] = set()
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.is_allow or not statement.matches_action(action):
                continue
            if not statement.matches_resource(self.resource_arn):
                continue
            for principal_arn in statement.aws_principals:
                if "*" in principal_arn:
                    continue
                if ":user/" in principal_arn or ":role/" in principal_arn:
                    principals.add(principal_arn)
        return tuple(sorted(principals))

    def wildcard_statements(
        self,
        action: str,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        selected: list[ResourcePolicyStatementRow] = []
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.matches_action(action):
                continue
            if not statement.matches_resource(self.resource_arn):
                continue
            if statement.is_deny:
                selected.append(row)
                continue
            if not statement.is_allow:
                continue
            if "*" in statement.aws_principals or statement.not_principal is not None:
                selected.append(row)
        return tuple(selected)
