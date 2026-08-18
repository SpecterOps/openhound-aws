from collections.abc import Collection, Iterable, Iterator
from dataclasses import replace
from functools import cached_property
from typing import TYPE_CHECKING, Any, Literal, cast

from dlt.common import json

from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.constraints import (
    PreparedPrincipalConstraints,
    evaluate_direct_grant_constraints,
)
from openhound_aws.permissions.evidence import (
    EMPTY_CONDITION_EVIDENCE,
    ConditionEvidence,
    alternative_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.types import (
    AuthorizationDecision,
    BoundaryMode,
    DirectGrantPermissionRow,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import (
    ConditionResult,
    EvaluationContext,
    Statement,
    parse_statement,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


class PermissionProjector:
    """Project finalized AWS permission facts into primitive and meta candidates."""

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
            allow_sources=permission.allow_sources,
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
                allow_sources=tuple(
                    dict.fromkeys(
                        source
                        for candidate in constituents
                        for source in candidate.allow_sources
                    )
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
            tuple[str, str, str], dict[str, PermissionEdgeCandidate]
        ] = {}

        # For each candidate (ie. permission + edge kind)
        for candidate in candidates:
            # Group by principal_arn, resource_arn, resource_type
            endpoint = (
                candidate.principal_arn,
                candidate.resource_arn,
                candidate.resource_type,
            )

            # Create an additional lookup with the Edge kind as it's key
            candidates_by_kind = consolidated.setdefault(endpoint, {})

            existing = candidates_by_kind.get(candidate.kind)
            if existing is None:
                candidates_by_kind[candidate.kind] = candidate
                continue

            candidates_by_kind[candidate.kind] = replace(
                existing,
                condition_evidence=existing.condition_evidence.alternative(
                    candidate.condition_evidence
                ),
                allow_sources=tuple(
                    dict.fromkeys((*existing.allow_sources, *candidate.allow_sources))
                ),
                composed=existing.composed and candidate.composed,
                traversable=existing.traversable or candidate.traversable,
            )

        # Now return the consolidated list of permissions, where
        # each group (principal, resource, type) contains the permissions where
        # the edge kind is it's key
        return consolidated

    def _finalize_candidates(
        self, candidates: Iterable[PermissionEdgeCandidate]
    ) -> Iterator[PermissionEdgeCandidate]:
        """Preserve effective primitives and append their BloodHound meta edges."""

        # Group the permissions/edges by its principal_arn, resource_arn, resource_type group
        candidates_by_endpoint = self._consolidate_candidates(candidates)

        for candidates_by_kind in candidates_by_endpoint.values():
            yield from candidates_by_kind.values()

        for candidates_by_kind in candidates_by_endpoint.values():
            yield from self._meta_candidates(candidates_by_kind)

    def project(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project finalized permissions without performing authorization evaluation."""

        # Yields the same permissions but enriched with the mapped BloodHound edge
        edge_candidates = self._edge_candidates(permissions)

        # Finalize the edges by adding optional meta edges, ie. a combination of permissions resulting
        # in a "grouped" edge.
        yield from self._finalize_candidates(edge_candidates)


class Permissions(PermissionProjector):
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

    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Fetch the generic AWS policy result targeting this resource ARN. The data contains:
        a principal arn, action allowed, resource in scope and if the evaluation has a condition.
        This can be overwritten by a custom permission class."""

        return self.lookup.permissions_for_resource(self.resource_arn)

    @cached_property
    def permissions(self) -> tuple[ProvisionalPermission, ...]:
        """Return permissions already allowed by IAM, boundaries, SCPs, and RCPs."""
        return tuple(
            ProvisionalPermission.from_lookup_row(row)
            for row in self._lookup_permissions()
        )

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

            if permission.condition_evidence.has_resource_selectors:
                context = EvaluationContext.from_principal(
                    self.lookup,
                    permission.principal_arn,
                ).with_resource_account(
                    self.lookup,
                    permission.resource_account_id,
                )
                context = context.with_resource(
                    self.lookup,
                    permission.resource_arn,
                )
                resolved_evidence = permission.condition_evidence.resolve(
                    context,
                    permission.resource_arn,
                )
                if resolved_evidence is None:
                    continue
                permission = replace(
                    permission,
                    condition_evidence=resolved_evidence,
                )

            # So only yield permissions that are in scope, and not cross-account
            yield EvaluatedPermission.from_provisional(permission)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Apply the default AWS evaluation path for resources without policy exceptions."""
        yield from self.identity_permissions(self.actions)

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Return the final graph projection of effective AWS permissions. This is a combination of both "primitive" edges and "meta" edges"""

        # Yields valuated permissions. In this case, already evaluated by the DuckDB pipeline but filtered
        # for permissions that are in scope based on a list of resource-specific actions
        evaluated_permissions = self._evaluate_permissions()
        yield from self.project(evaluated_permissions)


class PrincipalPermissionScope(Permissions):
    """Evaluate the bounded permission subset looked up by principal ARN."""

    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Fetch only actions required by principal-owned evaluators."""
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

    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        return self.lookup.permissions_for_account(self.account_id)


class ResourcePolicyPermissions(Permissions):
    """Evaluate resource-owned policies and direct grants for one AWS resource."""

    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        statement_rows: Iterable[tuple | ResourcePolicyStatementRow] | None = None,
        permission_rows: Iterable[tuple | ProvisionalPermission] | None = None,
        direct_permission_rows: Iterable[
            tuple | DirectGrantPermissionRow
        ] | None = None,
    ) -> None:
        """Initialize the evaluator with the target resource and lookup context."""
        super().__init__(resource_arn, lookup)

        # Store the resource metadata required to build requests and evaluated permissions.
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type
        self._parsed_statements: dict[str, Statement | None] = {}
        self._provided_statement_rows = (
            tuple(
                ResourcePolicyStatementRow.from_lookup_row(row)
                for row in statement_rows
            )
            if statement_rows is not None
            else None
        )
        self._provided_permission_rows = (
            tuple(
                ProvisionalPermission.from_lookup_row(row)
                for row in permission_rows
            )
            if permission_rows is not None
            else None
        )
        self._provided_direct_permission_rows = (
            tuple(direct_permission_rows)
            if direct_permission_rows is not None
            else None
        )

    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Fetch only permissions that require finalization by this resource."""
        if self._provided_permission_rows is not None:
            return self._provided_permission_rows
        return self.lookup.resource_model_permissions_for_resource(self.resource_arn)

    @property
    def sql_direct_grants_available(self) -> bool:
        """Return whether lookup exposes materialized direct-grant decisions."""
        return self._provided_direct_permission_rows is not None or callable(
            getattr(self.lookup, "iter_direct_grant_permissions_for_resource", None)
        )

    @property
    def account_direct_grants_available(self) -> bool:
        """Return whether direct grants use account-origin conversion transport."""
        return self._provided_direct_permission_rows is not None or any(
            callable(getattr(self.lookup, method_name, None))
            for method_name in (
                "iter_final_permissions_for_account",
                "iter_role_direct_grant_permissions_for_account",
            )
        )

    def direct_grant_permissions(
        self,
        *,
        actions: Collection[str] | None = None,
        authorization_sources: Collection[str] | None = None,
        python_evaluation_only: bool = False,
    ) -> Iterator[EvaluatedPermission]:
        """Yield SQL-final direct grants owned by this resource evaluator."""
        if self._provided_direct_permission_rows is not None:
            rows = self._provided_direct_permission_rows
        else:
            lookup = getattr(
                self.lookup,
                "iter_direct_grant_permissions_for_resource",
                None,
            )
            if not callable(lookup):
                return
            rows = lookup(self.resource_arn)

        for raw_row in rows:
            row = DirectGrantPermissionRow.from_lookup_row(raw_row)
            if python_evaluation_only and not row.contains_policy_variables:
                continue
            if actions is not None and row.action not in actions:
                continue
            if (
                authorization_sources is not None
                and row.authorization_source not in authorization_sources
            ):
                continue
            permission = self.evaluate_direct_grant_row(row)
            if permission is not None:
                yield permission

    def evaluate_direct_grant_row(
        self,
        row: DirectGrantPermissionRow | tuple,
    ) -> EvaluatedPermission | None:
        """Resolve only SQL-final rows explicitly marked for Python evaluation."""
        row = DirectGrantPermissionRow.from_lookup_row(row)
        if not row.contains_policy_variables:
            return row.as_evaluated_permission()

        request = PermissionRequest(
            principal_arn=row.principal_arn,
            principal_account_id=row.principal_account_id,
            action=row.action,
            resource_arn=row.evaluation_arn,
            resource_account_id=row.resource_account_id,
        )
        if row.requires_python_evaluation:
            decision = self.evaluate_direct_grant(
                request,
                BoundaryMode(row.boundary_mode),
                require_policy_allow=row.authorization_source
                in {
                    "resource_policy_exact",
                    "resource_policy_wildcard",
                },
            )
            if not decision.allowed:
                return None
            condition_evidence = decision.condition_evidence
        else:
            condition_evidence = ConditionEvidence.from_json(row.conditions)
            if not condition_evidence.allows(
                self._evaluation_context(request),
                request.resource_arn,
            ):
                return None

        return EvaluatedPermission(
            principal_arn=row.principal_arn,
            principal_account_id=row.principal_account_id,
            action=row.action,
            resource_arn=row.resource_arn,
            resource_account_id=row.resource_account_id,
            resource_type=row.resource_type,
            condition_evidence=condition_evidence,
        )

    def principal_account_id(self, principal_arn: str) -> str | None:
        """Resolve the owning account ID for a collected IAM principal."""

        # The principal condition context contains the account ID in its first value.
        values = self.lookup.principal_condition_values(principal_arn)
        return values[0] if values else None

    def _request(
        self,
        principal_arn: str,
        principal_account_id: str,
        action: str,
    ) -> PermissionRequest:
        """Build an authorization request for an action on the target resource."""

        # Bind the caller and action to the resource owned by this evaluator.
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
        """Convert an allowed independent request into an evaluated permission."""

        # Independent resource grants do not have a provisional identity permission to reuse.
        return EvaluatedPermission(
            principal_arn=request.principal_arn,
            principal_account_id=request.principal_account_id,
            action=request.action,
            resource_arn=request.resource_arn,
            resource_account_id=request.resource_account_id,
            resource_type=self.resource_type,
            condition_evidence=condition_evidence or EMPTY_CONDITION_EVIDENCE,
        )

    @staticmethod
    def _evaluated_provisional(
        permission: ProvisionalPermission,
        condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission:
        """Add resource-policy evidence to a generically approved permission."""

        # Identity and resource-policy conditions are both required for this permission.
        return EvaluatedPermission(
            principal_arn=permission.principal_arn,
            principal_account_id=permission.principal_account_id,
            action=permission.action,
            resource_arn=permission.resource_arn,
            resource_account_id=permission.resource_account_id,
            resource_type=permission.resource_type,
            condition_evidence=permission.condition_evidence.require(
                condition_evidence or EMPTY_CONDITION_EVIDENCE
            ),
        )

    @property
    def statement_resource_arn(self) -> str:
        """Return the policy-owning ARN whose statements govern this resource."""
        return self.resource_arn

    @cached_property
    def statements(self) -> tuple[ResourcePolicyStatementRow, ...]:
        """Load and cache the normalized policy statements governing the resource."""

        if self._provided_statement_rows is not None:
            return self._provided_statement_rows

        # Descendant resources can override statement_resource_arn to use a parent policy.
        return tuple(
            ResourcePolicyStatementRow.from_lookup_row(row)
            for row in self.lookup.resource_policy_statements(
                self.statement_resource_arn
            )
        )

    def _parsed_statement(
        self,
        row: ResourcePolicyStatementRow,
    ) -> Statement | None:
        """Parse one statement once for the lifetime of this resource evaluator."""
        if row.statement_json not in self._parsed_statements:
            self._parsed_statements[row.statement_json] = parse_statement(
                row.statement_json
            )
        return self._parsed_statements[row.statement_json]

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        """Build principal and resource-account context for condition evaluation."""

        # Start with principal values, then add organization context for the target account.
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
        statements_match_action_resource: bool = False,
    ) -> AuthorizationDecision:
        """Evaluate matching resource-policy Allows, Denies, and conditions."""

        # When an Allow is not required, the resource policy acts only as a Deny filter.
        has_unconditional_allow = not require_allow

        # Unknown Denies remain prerequisites; unknown Allows are alternative grant paths.
        required_evidence: list[ConditionEvidence] = []
        allow_alternatives: list[ConditionEvidence] = []
        unconditional_allow_sources: list[str] = []
        clean_allow_sources: list[str] = []
        conditional_allow_sources: list[str] = []
        resolved_trust_allow_evidence: list[ConditionEvidence] = []

        # Callers can limit evaluation to preselected statements for wildcard expansion.
        rows = self.statements if statements is None else statements
        evaluation_context = context

        # Evaluate every statement that applies to this principal, action, and resource.
        for row in rows:
            statement = self._parsed_statement(row)
            if statement is None:
                continue

            # Statements outside the concrete request do not participate in the decision.
            if not statement.matches_principal(request.principal_arn):
                continue
            selector_result = ConditionResult.TRUE
            if not statements_match_action_resource:
                if not statement.matches_action(request.action):
                    continue
                variables_enabled = row.policy_version == "2012-10-17"
                has_variable_selector = (
                    variables_enabled and statement.has_resource_policy_variables
                )
                if has_variable_selector and evaluation_context is None:
                    evaluation_context = self._evaluation_context(request)
                selector_result, _ = statement.resource_match_details(
                    request.resource_arn,
                    evaluation_context if has_variable_selector else None,
                    variables_enabled=variables_enabled,
                )
                if selector_result == ConditionResult.FALSE:
                    continue

            if not statement.conditions:
                condition_result = ConditionResult.TRUE
            else:
                if evaluation_context is None:
                    evaluation_context = self._evaluation_context(request)
                condition_result = statement.evaluate_conditions(
                    evaluation_context,
                    variables_enabled=row.policy_version == "2012-10-17",
                )

            if (
                selector_result == ConditionResult.UNKNOWN
                and condition_result != ConditionResult.FALSE
            ):
                condition_result = ConditionResult.UNKNOWN

            # A known Deny blocks immediately; an unknown Deny is retained as evidence.
            if statement.is_deny:
                if condition_result == ConditionResult.TRUE:
                    return AuthorizationDecision(allowed=False)
                if condition_result == ConditionResult.UNKNOWN:
                    required_evidence.append(
                        self._condition_evidence(
                            row,
                            "Deny",
                            statement=(
                                statement
                                if selector_result == ConditionResult.UNKNOWN
                                else None
                            ),
                            evaluation_resource_arn=(
                                request.resource_arn
                                if selector_result == ConditionResult.UNKNOWN
                                else None
                            ),
                        )
                    )
                continue

            # Only Allow statements can satisfy a required resource-policy grant.
            if not statement.is_allow:
                continue
            if condition_result == ConditionResult.TRUE:
                has_unconditional_allow = True
                if require_allow:
                    source = self._resource_policy_allow_source(row)
                    if statement.conditions:
                        clean_allow_sources.append(source)
                        if row.policy_eval_type == "role_trust":
                            resolved_trust_allow_evidence.append(
                                self._condition_evidence(
                                    row,
                                    "Allow",
                                    resolution="true",
                                    defaulted=False,
                                )
                            )
                    else:
                        unconditional_allow_sources.append(source)
            elif condition_result == ConditionResult.UNKNOWN and require_allow:
                conditional_allow_sources.append(
                    self._resource_policy_allow_source(row)
                )
                allow_alternatives.append(
                    self._condition_evidence(
                        row,
                        "Allow",
                        statement=(
                            statement
                            if selector_result == ConditionResult.UNKNOWN
                            else None
                        ),
                        evaluation_resource_arn=(
                            request.resource_arn
                            if selector_result == ConditionResult.UNKNOWN
                            else None
                        ),
                    )
                )

        # Every unresolved Deny must be avoided for the permission to remain usable.
        evidence = require_condition_evidence(required_evidence)

        # If no unconditional Allow exists, any unresolved Allow can satisfy the grant.
        if not has_unconditional_allow and allow_alternatives:
            evidence = evidence.require(
                alternative_condition_evidence(allow_alternatives)
            )

        # A resolved role-trust condition is still useful relationship evidence.
        # Keep it only when no unconditional trust statement grants the same request.
        if not unconditional_allow_sources and resolved_trust_allow_evidence:
            evidence = evidence.require(
                alternative_condition_evidence(resolved_trust_allow_evidence)
            )

        return AuthorizationDecision(
            allowed=has_unconditional_allow or bool(allow_alternatives),
            condition_evidence=evidence,
            allow_sources=tuple(
                dict.fromkeys(
                    unconditional_allow_sources
                    or clean_allow_sources
                    or conditional_allow_sources
                )
            ),
        )

    @staticmethod
    def _resource_policy_allow_source(row: ResourcePolicyStatementRow) -> str:
        """Format a resource-policy statement like AWSHound's source labels."""
        statement_index = row.statement_id.rsplit(":", 1)[-1]
        policy_name = (
            "bucket-policy" if row.resource_type == "s3:bucket" else "resource-policy"
        )
        return f"{policy_name}/{statement_index}"

    @staticmethod
    def _condition_evidence(
        row: ResourcePolicyStatementRow,
        effect: Literal["Allow", "Deny"],
        *,
        statement: Statement | None = None,
        evaluation_resource_arn: str | None = None,
        resolution: str = "unknown",
        defaulted: bool = True,
    ) -> ConditionEvidence:
        """Convert a statement condition into scoped edge evidence."""

        # Preserve valid condition JSON as structured data and malformed input as raw text.
        try:
            condition = cast(
                "dict[str, Any] | str | None",
                json.loads(row.condition) if row.condition else None,
            )
        except json.JSONDecodeError:
            condition = row.condition

        # Scope the evidence to the resource policy and contributing statement.
        return ConditionEvidence.from_scope(
            evaluation_type=row.policy_eval_type,
            evaluation_scope=row.policy_resource_arn,
            statement_id=row.statement_id,
            condition=condition,
            resource=statement.resource if statement is not None else None,
            not_resource=statement.not_resource if statement is not None else None,
            evaluation_resource_arn=evaluation_resource_arn,
            policy_version=row.policy_version,
            effect=effect,
            resolution=resolution,
            defaulted=defaulted,
        )

    def evaluate_direct_grant(
        self,
        request: PermissionRequest,
        boundary_mode: BoundaryMode,
        *,
        require_policy_allow: bool = True,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
        statements_match_action_resource: bool = False,
        context: EvaluationContext | None = None,
        prepared_constraints: PreparedPrincipalConstraints | None = None,
    ) -> AuthorizationDecision:
        """Intersect a direct resource grant with boundary and organization constraints."""

        # Reuse one request context for the resource policy and all principal constraints.
        if context is None:
            context = self._evaluation_context(request)

        # First establish that the resource policy does not deny, and allows when required.
        policy_decision = self.evaluate_resource_policy(
            request,
            require_allow=require_policy_allow,
            context=context,
            statements=statements,
            statements_match_action_resource=statements_match_action_resource,
        )
        if not policy_decision.allowed:
            return policy_decision

        # Then apply the principal's boundary, SCPs, and RCPs to the direct grant.
        constraint_decision = evaluate_direct_grant_constraints(
            self.lookup,
            request,
            boundary_mode,
            context=context,
            prepared=prepared_constraints,
        )
        if not constraint_decision.allowed:
            return constraint_decision

        # Both policy layers must remain satisfied, so their evidence is combined with AND.
        return AuthorizationDecision(
            allowed=True,
            condition_evidence=policy_decision.condition_evidence.require(
                constraint_decision.condition_evidence
            ),
            allow_sources=policy_decision.allow_sources,
        )

    def exact_principals(
        self,
        action: str,
    ) -> tuple[str, ...]:
        """Return exact IAM user and role principals allowed for the action."""

        # A set deduplicates principals repeated across multiple matching statements.
        principals: set[str] = set()

        # Inspect every policy statement for a concrete Allow on this action/resource.
        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None:
                continue
            if not statement.is_allow or not statement.matches_action(action):
                continue
            if (
                not statement.has_resource_policy_variables
                and not statement.matches_resource(self.resource_arn)
            ):
                continue

            # Keep only exact IAM user/role ARNs; wildcard selectors use a separate path.
            for principal_arn in statement.aws_principals:
                if "*" in principal_arn:
                    continue
                if ":user/" in principal_arn or ":role/" in principal_arn:
                    principals.add(principal_arn)
        return tuple(principals)

    def wildcard_statements(
        self,
        action: str,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        """Return matching Denies and broad Allow statements for principal expansion."""

        # Preserve source rows because later evaluation still needs statement metadata.
        selected: list[ResourcePolicyStatementRow] = []

        # Select statements that apply to the requested action and target resource.
        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None:
                continue
            if not statement.matches_action(action):
                continue
            if (
                not statement.has_resource_policy_variables
                and not statement.matches_resource(self.resource_arn)
            ):
                continue

            # Denies must be retained because they can restrict any expanded principal.
            if statement.is_deny:
                selected.append(row)
                continue
            if not statement.is_allow:
                continue

            # Broad Allows require expansion across collected principals.
            if "*" in statement.aws_principals or statement.not_principal is not None:
                selected.append(row)
        return tuple(selected)
