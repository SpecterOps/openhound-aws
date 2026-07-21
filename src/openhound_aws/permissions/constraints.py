import json
from collections import defaultdict
from collections.abc import Iterable
from typing import TYPE_CHECKING, Literal

from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.types import (
    AuthorizationDecision,
    BoundaryMode,
    ConstraintPolicyStatementRow,
    PermissionRequest,
)
from openhound_aws.statements import (
    ConditionResult,
    EvaluationContext,
    parse_statement,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


def _condition_evidence(
    row: ConstraintPolicyStatementRow,
    effect: Literal["Allow", "Deny"],
) -> ConditionEvidence:
    try:
        condition: object = json.loads(row.condition) if row.condition else None
    except json.JSONDecodeError:
        condition = row.condition
    return ConditionEvidence.from_scope(
        evaluation_type=row.evaluation_type,
        evaluation_scope=row.evaluation_scope,
        statement_id=row.statement_id,
        policy_identifier=row.policy_identifier,
        condition=condition,
        effect=effect,
    )


def _evaluate_scope(
    rows: Iterable[ConstraintPolicyStatementRow],
    request: PermissionRequest,
    context: EvaluationContext,
    *,
    require_allow: bool,
) -> AuthorizationDecision:
    has_allow = not require_allow
    has_unconditional_allow = not require_allow
    required_evidence: list[ConditionEvidence] = []
    allow_alternatives: list[ConditionEvidence] = []

    for row in rows:
        statement = parse_statement(row.statement_json)
        if statement is None:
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
                required_evidence.append(_condition_evidence(row, "Deny"))
            continue

        if not statement.is_allow:
            continue
        if condition_result == ConditionResult.TRUE:
            has_allow = True
            has_unconditional_allow = True
        elif condition_result == ConditionResult.UNKNOWN:
            has_allow = True
            if require_allow:
                allow_alternatives.append(_condition_evidence(row, "Allow"))

    evidence = require_condition_evidence(required_evidence)
    if require_allow and not has_unconditional_allow and allow_alternatives:
        evidence = evidence.require(alternative_condition_evidence(allow_alternatives))

    return AuthorizationDecision(
        allowed=has_allow,
        condition_evidence=evidence,
    )


def evaluate_direct_grant_constraints(
    lookup: "AWSLookup",
    request: PermissionRequest,
    boundary_mode: BoundaryMode,
    *,
    context: EvaluationContext | None = None,
) -> AuthorizationDecision:
    """Apply generic policy ceilings to a resource-policy-only grant."""
    if context is None:
        context = EvaluationContext.from_principal(
            lookup,
            request.principal_arn,
        ).with_resource_account(lookup, request.resource_account_id)
    principal_rows = lookup.principal_constraint_statements(request.principal_arn)
    evidence: list[ConditionEvidence] = []

    identity_decision = _evaluate_scope(
        (row for row in principal_rows if row.evaluation_type == "identity"),
        request,
        context,
        require_allow=False,
    )
    if not identity_decision.allowed:
        return identity_decision
    evidence.append(identity_decision.condition_evidence)

    if lookup.permission_boundary(request.principal_arn) is not None:
        boundary_decision = _evaluate_scope(
            (
                row
                for row in principal_rows
                if row.evaluation_type == "permissions_boundary"
            ),
            request,
            context,
            require_allow=boundary_mode == BoundaryMode.REQUIRE_ALLOW,
        )
        if not boundary_decision.allowed:
            return boundary_decision
        evidence.append(boundary_decision.condition_evidence)

    if ":role/aws-service-role/" not in request.principal_arn:
        for evaluation_type, account_id in (
            ("scp", request.principal_account_id),
            ("rcp", request.resource_account_id),
        ):
            if account_id is None:
                continue
            rows = lookup.organization_constraint_statements(
                evaluation_type,
                account_id,
            )
            by_scope: dict[str, list[ConstraintPolicyStatementRow]] = defaultdict(list)
            for row in rows:
                by_scope[row.evaluation_scope].append(row)

            for scope in lookup.organization_policy_scopes(
                evaluation_type,
                account_id,
            ):
                scope_decision = _evaluate_scope(
                    by_scope.get(scope, ()),
                    request,
                    context,
                    require_allow=True,
                )
                if not scope_decision.allowed:
                    return scope_decision
                evidence.append(scope_decision.condition_evidence)

    return AuthorizationDecision(
        allowed=True,
        condition_evidence=require_condition_evidence(evidence),
    )
