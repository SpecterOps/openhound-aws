from collections.abc import Iterable
from functools import cached_property
from typing import TYPE_CHECKING, Any, Literal, cast

from dlt.common import json

from openhound_aws.permissions.base import Permissions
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
    EvaluatedPermission,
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


class S3ResourcePolicyEvaluator(Permissions):
    """Evaluate S3 bucket policies, ACL grants, and object authorization."""

    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        statement_rows: Iterable[tuple | ResourcePolicyStatementRow] = (),
        permission_rows: Iterable[tuple | ProvisionalPermission] = (),
    ) -> None:
        """Initialize S3 evaluation with the target and normalized statements."""
        super().__init__(
            resource_arn,
            lookup,
            permission_rows=permission_rows,
        )

        # Store the resource metadata required to build requests and evaluated permissions.
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type
        self._parsed_statements: dict[str, Statement | None] = {}
        self._statement_rows = tuple(
            ResourcePolicyStatementRow.from_lookup_row(row)
            for row in statement_rows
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

        return self._statement_rows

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
        except ValueError:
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

