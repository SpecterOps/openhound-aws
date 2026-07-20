import json
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from typing import TYPE_CHECKING

from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.evaluation import (
    evaluate_direct_grant_constraints,
    merge_condition_evidence,
    parse_statement,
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
from openhound_aws.statements import ConditionResult, EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


class Permissions:
    def __init__(
        self,
        resource_arn: str,
        lookup: "AWSLookup",
        actions: Collection[str] | None = None,
    ) -> None:
        self.resource_arn = resource_arn
        self.lookup = lookup
        self.actions = actions
        self._permissions: tuple[ProvisionalPermission, ...] | None = None

    @property
    def permissions(self) -> tuple[ProvisionalPermission, ...]:
        if self._permissions is None:
            self._permissions = self._lookup_permissions()
        return self._permissions

    def _lookup_permissions(self) -> tuple[ProvisionalPermission, ...]:
        return self.lookup.permissions_for_resource(self.resource_arn)

    def principal_account_id(self, principal_arn: str) -> str | None:
        values = self.lookup.principal_condition_values(principal_arn)
        return values[0] if values else None

    def identity_only_permissions(
        self,
        actions: Collection[str] | None = None,
        *,
        permissions: Iterable[ProvisionalPermission] | None = None,
    ) -> Iterator[EvaluatedPermission]:
        rows = self.permissions if permissions is None else permissions
        for permission in rows:
            if (
                permission.resource_account_id is not None
                and permission.principal_account_id != permission.resource_account_id
            ):
                continue
            if permission.resource_has_policy or permission.resource_has_conditions:
                continue
            if actions is not None and permission.action not in actions:
                continue
            yield EvaluatedPermission.from_provisional(permission)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_only_permissions(self.actions)

    def _primitive_candidate(
        self,
        permission: EvaluatedPermission,
    ) -> PermissionEdgeCandidate | None:
        """Map the action to edge kind. Ie. only process edges we actually have mapped"""
        kind = ACTION_TO_EDGE_KIND.get(permission.action)
        if kind is None:
            return None

        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=permission.resource_arn,
            resource_type=permission.resource_type,
            kind=kind,
            conditions=permission.conditions,
            composed=permission.composed,
            traversable=permission.traversable,
        )

    def _primitive_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        for permission in permissions:
            candidate = self._primitive_candidate(permission)
            if candidate is not None:
                yield candidate

    def _meta_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Add semantic and composite edges without removing primitives."""
        grouped: dict[tuple[str, str, str], list[PermissionEdgeCandidate]] = (
            defaultdict(list)
        )
        for candidate in candidates:
            grouped[
                (
                    candidate.principal_arn,
                    candidate.resource_arn,
                    candidate.resource_type,
                )
            ].append(candidate)

        for (principal_arn, resource_arn, resource_type), group in grouped.items():
            by_kind: dict[str, list[PermissionEdgeCandidate]] = defaultdict(list)
            for candidate in group:
                by_kind[candidate.kind].append(candidate)
            for definition in META_EDGE_DEFINITIONS:
                if definition.resource_type != resource_type:
                    continue
                if not definition.constituents.issubset(by_kind):
                    continue
                constituents = [
                    candidate
                    for kind in definition.constituents
                    for candidate in by_kind[kind]
                ]
                yield PermissionEdgeCandidate(
                    principal_arn=principal_arn,
                    resource_arn=resource_arn,
                    resource_type=resource_type,
                    kind=definition.kind,
                    conditions=merge_condition_evidence(
                        *(candidate.conditions for candidate in constituents)
                    ),
                    composed=True,
                    traversable=definition.traversable,
                )

    @property
    def _raw_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._primitive_candidates(self._evaluate_permissions())

    def _consolidate_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Merge/deduplicate candidates originating from multiple candidates-generators."""

        # Deduplicate the candidates by the source principa, resource_arn, resource type and edge kind
        grouped: dict[tuple[str, str, str, str], list[PermissionEdgeCandidate]] = (
            defaultdict(list)
        )
        for candidate in candidates:
            grouped[
                (
                    candidate.principal_arn,
                    candidate.resource_arn,
                    candidate.resource_type,
                    candidate.kind,
                )
            ].append(candidate)

        # Yield an edge based on the deduplicated candidates
        for (
            principal_arn,
            resource_arn,
            resource_type,
            kind,
        ), alternatives in sorted(grouped.items()):
            conditions = (
                ""
                if any(not candidate.conditions for candidate in alternatives)
                else merge_condition_evidence(
                    *(candidate.conditions for candidate in alternatives)
                )
            )
            services = {
                service.strip()
                for candidate in alternatives
                for service in candidate.services.split(",")
                if service.strip()
            }
            rewrite_services = {
                service.strip()
                for candidate in alternatives
                for service in candidate.services_via_trust_rewrite.split(",")
                if service.strip()
            }

            yield PermissionEdgeCandidate(
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                resource_type=resource_type,
                kind=kind,
                conditions=conditions,
                composed=all(candidate.composed for candidate in alternatives),
                traversable=any(candidate.traversable for candidate in alternatives),
                services=", ".join(sorted(services)),
                services_via_trust_rewrite=", ".join(sorted(rewrite_services)),
                has_trust_rewrite_path=any(
                    candidate.has_trust_rewrite_path for candidate in alternatives
                ),
            )

    def _finalize_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Yield consolidated primitive candidates and their meta candidates."""

        # Deduplicate consolidate_candidates
        consolidated_candidates = tuple(self._consolidate_candidates(candidates))

        yield from consolidated_candidates

        yield from self._meta_candidates(consolidated_candidates)

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Yield the finalized candidates, using the base _raw_candidates output or the custom class own' implementation"""
        yield from self._finalize_candidates(self._raw_candidates)


class PrincipalPermissions(Permissions):
    def _lookup_permissions(self) -> tuple[ProvisionalPermission, ...]:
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
    def __init__(self, resource_arn: str, lookup: "AWSLookup") -> None:
        super().__init__(resource_arn, lookup)
        self._statements: tuple[ResourcePolicyStatementRow, ...] | None = None

    @property
    def statement_resource_arn(self) -> str:
        return self.resource_arn

    @property
    def statements(self) -> tuple[ResourcePolicyStatementRow, ...]:
        if self._statements is None:
            self._statements = tuple(
                row
                if isinstance(row, ResourcePolicyStatementRow)
                else ResourcePolicyStatementRow(*row)
                for row in self.lookup.resource_policy_statements(
                    self.statement_resource_arn
                )
            )
        return self._statements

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

        has_allow = not require_allow
        evidence: list[str] = []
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
                    evidence.append(self._condition_evidence(row))
                continue

            if not statement.is_allow:
                continue
            if condition_result == ConditionResult.TRUE:
                has_allow = True
            elif condition_result == ConditionResult.UNKNOWN:
                has_allow = True
                if require_allow:
                    evidence.append(self._condition_evidence(row))

        return AuthorizationDecision(
            allowed=has_allow,
            conditions=merge_condition_evidence(*evidence),
        )

    @staticmethod
    def _condition_evidence(row: ResourcePolicyStatementRow) -> str:
        try:
            condition: object = json.loads(row.condition) if row.condition else None
        except json.JSONDecodeError:
            condition = row.condition
        return json.dumps(
            [
                {
                    "evaluation_type": row.policy_eval_type,
                    "evaluation_scope": row.policy_resource_arn,
                    "statement_id": row.statement_id,
                    "condition": condition,
                    "resolution": "unknown",
                    "defaulted": True,
                }
            ]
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
            conditions=merge_condition_evidence(
                policy_decision.conditions,
                constraint_decision.conditions,
            ),
        )

    def exact_principals(
        self,
        action: str,
        resource_arn: str | None = None,
    ) -> tuple[str, ...]:
        target_arn = resource_arn or self.resource_arn
        principals: set[str] = set()
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.is_allow or not statement.matches_action(action):
                continue
            if not statement.matches_resource(target_arn):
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
        resource_arn: str | None = None,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        target_arn = resource_arn or self.resource_arn
        selected: list[ResourcePolicyStatementRow] = []
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if statement is None:
                continue
            if not statement.matches_action(action):
                continue
            if not statement.matches_resource(target_arn):
                continue
            if statement.is_deny:
                selected.append(row)
                continue
            if not statement.is_allow:
                continue
            if "*" in statement.aws_principals or statement.not_principal is not None:
                selected.append(row)
        return tuple(selected)
