import json
from collections import defaultdict
from collections.abc import Iterable, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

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
    Statement,
    parse_statement,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


@dataclass(frozen=True, slots=True)
class PreparedConstraintStatement:
    """Parsed constraint statement retained with its evidence source row."""

    row: ConstraintPolicyStatementRow
    statement: Statement


@dataclass(frozen=True, slots=True)
class PreparedConstraintScope:
    """Action-routed statements required by one organization-policy scope."""

    statements: tuple[PreparedConstraintStatement, ...]


@dataclass(frozen=True, slots=True)
class PreparedPrincipalConstraints:
    """Action-routed identity and policy-ceiling program for one request."""

    identity: tuple[PreparedConstraintStatement, ...]
    boundary: tuple[PreparedConstraintStatement, ...]
    has_boundary: bool
    scp: tuple[PreparedConstraintScope, ...]
    rcp: tuple[PreparedConstraintScope, ...]


def policy_statement_source(row: ConstraintPolicyStatementRow) -> str:
    """Format an IAM policy statement like AWSHound's allow-source labels."""
    policy_name = row.policy_identifier.rstrip("/").rsplit("/", 1)[-1]
    statement_index = row.statement_id.rsplit(":", 1)[-1]
    return f"{policy_name}/{statement_index}"


def prepare_constraint_statements(
    rows: Iterable[ConstraintPolicyStatementRow],
) -> tuple[PreparedConstraintStatement, ...]:
    """Parse a constraint row set once before concrete resource evaluation."""
    prepared: list[PreparedConstraintStatement] = []
    for row in rows:
        statement = parse_statement(row.statement_json)
        if statement is not None:
            prepared.append(
                PreparedConstraintStatement(
                    row=row,
                    statement=statement,
                )
            )
    return tuple(prepared)


def _statements_for_action(
    statements: Iterable[PreparedConstraintStatement],
    action: str,
) -> tuple[PreparedConstraintStatement, ...]:
    return tuple(
        prepared for prepared in statements if prepared.statement.matches_action(action)
    )


def _organization_scopes_for_action(
    statements: Iterable[PreparedConstraintStatement],
    scopes: Iterable[str],
    action: str,
) -> tuple[PreparedConstraintScope, ...]:
    by_scope: dict[str, list[PreparedConstraintStatement]] = defaultdict(list)
    for prepared in statements:
        if prepared.statement.matches_action(action):
            by_scope[prepared.row.evaluation_scope].append(prepared)
    return tuple(
        PreparedConstraintScope(statements=tuple(by_scope.get(scope, ())))
        for scope in scopes
    )


def prepare_principal_constraints(
    action: str,
    principal_statements: Iterable[PreparedConstraintStatement],
    *,
    has_boundary: bool,
    scp_statements: Iterable[PreparedConstraintStatement] = (),
    scp_scopes: Iterable[str] = (),
    rcp_statements: Iterable[PreparedConstraintStatement] = (),
    rcp_scopes: Iterable[str] = (),
) -> PreparedPrincipalConstraints:
    """Route already-parsed constraints to one principal/action program."""
    principal_for_action = _statements_for_action(principal_statements, action)
    return PreparedPrincipalConstraints(
        identity=tuple(
            prepared
            for prepared in principal_for_action
            if prepared.row.evaluation_type == "identity"
        ),
        boundary=tuple(
            prepared
            for prepared in principal_for_action
            if prepared.row.evaluation_type == "permissions_boundary"
        ),
        has_boundary=has_boundary,
        scp=_organization_scopes_for_action(
            scp_statements,
            scp_scopes,
            action,
        ),
        rcp=_organization_scopes_for_action(
            rcp_statements,
            rcp_scopes,
            action,
        ),
    )


def _condition_evidence(
    row: ConstraintPolicyStatementRow,
    effect: Literal["Allow", "Deny"],
    *,
    statement_resource: list[str] | str | None = None,
    statement_not_resource: list[str] | str | None = None,
    evaluation_resource_arn: str | None = None,
) -> ConditionEvidence:
    try:
        condition: dict[str, Any] | str | None = (
            json.loads(row.condition) if row.condition else None
        )
    except json.JSONDecodeError:
        condition = row.condition
    return ConditionEvidence.from_scope(
        evaluation_type=row.evaluation_type,
        evaluation_scope=row.evaluation_scope,
        statement_id=row.statement_id,
        policy_identifier=row.policy_identifier,
        condition=condition,
        resource=statement_resource,
        not_resource=statement_not_resource,
        evaluation_resource_arn=evaluation_resource_arn,
        policy_version=row.policy_version,
        effect=effect,
    )


def _evaluate_prepared_scope(
    rows: Iterable[PreparedConstraintStatement],
    request: PermissionRequest,
    context: EvaluationContext,
    *,
    require_allow: bool,
) -> AuthorizationDecision:
    has_allow = not require_allow
    has_unconditional_allow = not require_allow
    required_evidence: list[ConditionEvidence] = []
    allow_alternatives: list[ConditionEvidence] = []
    unconditional_allow_sources: list[str] = []
    clean_allow_sources: list[str] = []
    conditional_allow_sources: list[str] = []

    for prepared in rows:
        row = prepared.row
        statement = prepared.statement
        selector_result, _ = statement.resource_match_details(
            request.resource_arn,
            context if statement.has_resource_policy_variables else None,
            variables_enabled=row.policy_version == "2012-10-17",
        )
        if selector_result == ConditionResult.FALSE:
            continue

        condition_result = statement.evaluate_conditions(
            context,
            variables_enabled=row.policy_version == "2012-10-17",
        )
        if (
            selector_result == ConditionResult.UNKNOWN
            and condition_result != ConditionResult.FALSE
        ):
            condition_result = ConditionResult.UNKNOWN
        if statement.is_deny:
            if condition_result == ConditionResult.TRUE:
                return AuthorizationDecision(allowed=False)
            if condition_result == ConditionResult.UNKNOWN:
                required_evidence.append(
                    _condition_evidence(
                        row,
                        "Deny",
                        statement_resource=(
                            statement.resource
                            if selector_result == ConditionResult.UNKNOWN
                            else None
                        ),
                        statement_not_resource=(
                            statement.not_resource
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

        if not statement.is_allow:
            continue
        if condition_result == ConditionResult.TRUE:
            has_allow = True
            has_unconditional_allow = True
            if require_allow:
                source = policy_statement_source(row)
                if statement.conditions:
                    clean_allow_sources.append(source)
                else:
                    unconditional_allow_sources.append(source)
        elif condition_result == ConditionResult.UNKNOWN:
            has_allow = True
            if require_allow:
                conditional_allow_sources.append(policy_statement_source(row))
                allow_alternatives.append(
                    _condition_evidence(
                        row,
                        "Allow",
                        statement_resource=(
                            statement.resource
                            if selector_result == ConditionResult.UNKNOWN
                            else None
                        ),
                        statement_not_resource=(
                            statement.not_resource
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

    evidence = require_condition_evidence(required_evidence)
    if require_allow and not has_unconditional_allow and allow_alternatives:
        evidence = evidence.require(alternative_condition_evidence(allow_alternatives))

    return AuthorizationDecision(
        allowed=has_allow,
        condition_evidence=evidence,
        allow_sources=tuple(
            dict.fromkeys(
                unconditional_allow_sources
                or clean_allow_sources
                or conditional_allow_sources
            )
        ),
    )


def _evaluate_scope(
    rows: Iterable[ConstraintPolicyStatementRow],
    request: PermissionRequest,
    context: EvaluationContext,
    *,
    require_allow: bool,
) -> AuthorizationDecision:
    return _evaluate_prepared_scope(
        _statements_for_action(
            prepare_constraint_statements(rows),
            request.action,
        ),
        request,
        context,
        require_allow=require_allow,
    )


def evaluate_policy_document(
    policy_document: str,
    policy_identifier: str,
    request: PermissionRequest,
    context: EvaluationContext,
    *,
    evaluation_type: str = "permissions_boundary",
) -> AuthorizationDecision:
    """Evaluate one collected policy document as an authorization ceiling."""
    try:
        document = json.loads(policy_document)
    except (json.JSONDecodeError, TypeError):
        return AuthorizationDecision(allowed=False)

    if not isinstance(document, dict):
        return AuthorizationDecision(allowed=False)
    statements = document.get("Statement", ())
    if isinstance(statements, dict):
        statements = (statements,)
    if not isinstance(statements, (list, tuple)):
        return AuthorizationDecision(allowed=False)

    rows = tuple(
        ConstraintPolicyStatementRow(
            statement_id=f"{policy_identifier}:{index}",
            evaluation_type=evaluation_type,
            evaluation_scope=policy_identifier,
            policy_identifier=policy_identifier,
            statement_json=json.dumps(statement),
            condition=(
                json.dumps(statement.get("Condition"))
                if isinstance(statement, dict) and statement.get("Condition")
                else None
            ),
            policy_version=document.get("Version"),
        )
        for index, statement in enumerate(statements)
        if isinstance(statement, dict)
    )
    return _evaluate_scope(
        rows,
        request,
        context,
        require_allow=True,
    )


def _evaluate_principal_constraints(
    lookup: "AWSLookup",
    request: PermissionRequest,
    boundary_mode: BoundaryMode,
    *,
    require_identity_allow: bool,
    context: EvaluationContext | None = None,
    prepared: PreparedPrincipalConstraints | None = None,
) -> AuthorizationDecision:
    """Evaluate identity, boundary, and organization policy scopes."""
    if context is None:
        context = EvaluationContext.from_principal(
            lookup,
            request.principal_arn,
        ).with_resource_account(lookup, request.resource_account_id)
    evidence: list[ConditionEvidence] = []

    if prepared is None:
        principal_rows = lookup.principal_constraint_statements(request.principal_arn)
        identity_decision = _evaluate_scope(
            (row for row in principal_rows if row.evaluation_type == "identity"),
            request,
            context,
            require_allow=require_identity_allow,
        )
    else:
        identity_decision = _evaluate_prepared_scope(
            prepared.identity,
            request,
            context,
            require_allow=require_identity_allow,
        )
    if not identity_decision.allowed:
        return identity_decision
    evidence.append(identity_decision.condition_evidence)

    has_boundary = (
        lookup.permission_boundary(request.principal_arn) is not None
        if prepared is None
        else prepared.has_boundary
    )
    if has_boundary:
        if prepared is None:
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
        else:
            boundary_decision = _evaluate_prepared_scope(
                prepared.boundary,
                request,
                context,
                require_allow=boundary_mode == BoundaryMode.REQUIRE_ALLOW,
            )
        if not boundary_decision.allowed:
            return boundary_decision
        evidence.append(boundary_decision.condition_evidence)

    if ":role/aws-service-role/" not in request.principal_arn:
        if prepared is None:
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
                by_scope: dict[
                    str,
                    list[ConstraintPolicyStatementRow],
                ] = defaultdict(list)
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
        else:
            for prepared_scope in (*prepared.scp, *prepared.rcp):
                scope_decision = _evaluate_prepared_scope(
                    prepared_scope.statements,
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
        allow_sources=identity_decision.allow_sources,
    )


def evaluate_direct_grant_constraints(
    lookup: "AWSLookup",
    request: PermissionRequest,
    boundary_mode: BoundaryMode,
    *,
    context: EvaluationContext | None = None,
    prepared: PreparedPrincipalConstraints | None = None,
) -> AuthorizationDecision:
    """Apply generic policy ceilings to a resource-policy-only grant."""
    return _evaluate_principal_constraints(
        lookup,
        request,
        boundary_mode,
        require_identity_allow=False,
        context=context,
        prepared=prepared,
    )


def evaluate_identity_request_constraints(
    lookup: "AWSLookup",
    request: PermissionRequest,
    *,
    context: EvaluationContext | None = None,
    prepared: PreparedPrincipalConstraints | None = None,
) -> AuthorizationDecision:
    """Require an identity Allow and every applicable policy ceiling."""
    return _evaluate_principal_constraints(
        lookup,
        request,
        BoundaryMode.REQUIRE_ALLOW,
        require_identity_allow=True,
        context=context,
        prepared=prepared,
    )


def _prepared_constraint_sequence(
    prepared: PreparedPrincipalConstraints,
) -> tuple[PreparedConstraintStatement, ...]:
    """Return the selector evaluation order used by one prepared program."""
    return (
        *prepared.identity,
        *prepared.boundary,
        *(
            statement
            for scope in (*prepared.scp, *prepared.rcp)
            for statement in scope.statements
        ),
    )


def evaluate_identity_request_constraints_batch(
    lookup: "AWSLookup",
    request: PermissionRequest,
    resource_arns: tuple[str, ...],
    *,
    context: EvaluationContext,
    prepared: PreparedPrincipalConstraints,
    static_selector_cache: MutableMapping[
        tuple[str | None, str],
        tuple[ConditionResult, ...],
    ]
    | None = None,
) -> tuple[AuthorizationDecision, ...]:
    """Reuse one scalar decision for resources with identical selector results.

    Conditions use the shared request context and are therefore invariant within
    this batch. Unknown variable selectors stay on the scalar path because their
    evidence records the concrete evaluation ARN.
    """
    if not resource_arns:
        return ()
    if len(resource_arns) == 1:
        return (
            evaluate_identity_request_constraints(
                lookup,
                request,
                context=context,
                prepared=prepared,
            ),
        )

    selector_results: list[tuple[ConditionResult, ...]] = []
    for constraint in _prepared_constraint_sequence(prepared):
        row = constraint.row
        statement = constraint.statement
        cache_key = row.policy_version, row.statement_json
        results = (
            static_selector_cache.get(cache_key)
            if (
                static_selector_cache is not None
                and not statement.has_resource_policy_variables
            )
            else None
        )
        if results is None:
            variables_enabled = row.policy_version == "2012-10-17"
            results = tuple(
                statement.resource_match_details(
                    resource_arn,
                    context if statement.has_resource_policy_variables else None,
                    variables_enabled=variables_enabled,
                )[0]
                for resource_arn in resource_arns
            )
            if (
                static_selector_cache is not None
                and not statement.has_resource_policy_variables
            ):
                static_selector_cache[cache_key] = results
        selector_results.append(results)

    decisions: list[AuthorizationDecision | None] = [None] * len(resource_arns)
    reusable_groups: dict[tuple[ConditionResult, ...], list[int]] = defaultdict(list)
    scalar_indexes: list[int] = []
    for index in range(len(resource_arns)):
        signature = tuple(results[index] for results in selector_results)
        if ConditionResult.UNKNOWN in signature:
            scalar_indexes.append(index)
        else:
            reusable_groups[signature].append(index)

    def request_for(index: int) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=request.principal_arn,
            principal_account_id=request.principal_account_id,
            action=request.action,
            resource_arn=resource_arns[index],
            resource_account_id=request.resource_account_id,
        )

    for indexes in reusable_groups.values():
        decision = evaluate_identity_request_constraints(
            lookup,
            request_for(indexes[0]),
            context=context,
            prepared=prepared,
        )
        for index in indexes:
            decisions[index] = decision

    for index in scalar_indexes:
        decisions[index] = evaluate_identity_request_constraints(
            lookup,
            request_for(index),
            context=context,
            prepared=prepared,
        )

    assert all(decision is not None for decision in decisions)
    return tuple(decision for decision in decisions if decision is not None)
