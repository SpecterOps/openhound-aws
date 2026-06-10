"""Shared algorithm for resolving matched policy statements.

Every condition-aware evaluator (identity policies, trust policies, S3,
Lambda, KMS) routes through :func:`resolve_matched_statements` so the
tri-state attacker-bias rule cannot drift across call sites
(Convention #12).

Inputs are pre-filtered: callers do their own matching of statements to
the (action, resource) under evaluation, then pass two lists of
``MatchedStatement(condition, source)`` tuples — one for ``Allow``
statements, one for ``Deny`` statements. This helper takes it from
there: tri-state condition resolution, effect-aware bias, clean-allow
short-circuit, OR-union of residuals on the surviving conditional
allows.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from awshound.core.evaluation.conditions.bias import (
    Outcome,
    apply_condition_bias,
)
from awshound.core.evaluation.conditions.condition_evaluator import (
    resolve_condition,
)
from awshound.core.evaluation.conditions.resolution import Resolution
from awshound.core.evaluation.policy_variables import PolicyVariableContext

ContextFactory = Callable[[], PolicyVariableContext]

# Cached blank context: used when no matched statement has a condition,
# so the resolver never reads from it. Singleton avoids per-call
# allocation in the hot unconditional path.
_BLANK_CONTEXT = PolicyVariableContext()


@dataclass(frozen=True)
class MatchedStatement:
    """A statement already matched to the action+resource under evaluation."""

    condition: dict[str, Any] | None
    source: str


@dataclass(frozen=True)
class StatementResolutionResult:
    """Outcome of resolving a set of matched allow/deny statements."""

    allowed: bool = False
    denied: bool = False
    conditions: list[dict[str, Any]] = field(default_factory=list)
    allow_sources: list[str] = field(default_factory=list)
    deny_sources: list[str] = field(default_factory=list)


def resolve_matched_statements(
    matched_allows: Sequence[MatchedStatement],
    matched_denies: Sequence[MatchedStatement],
    context_factory: ContextFactory | PolicyVariableContext,
) -> StatementResolutionResult:
    """Resolve matched statements to a final allow/deny decision.

    ``context_factory`` may be either a zero-arg callable that builds
    the :class:`PolicyVariableContext` or a pre-built context. The
    callable form is invoked only when at least one matched statement
    has a non-None Condition — this keeps the unconditional path free
    of the two-DB-lookup cost of ``get_policy_variable_context``
    (the dominant cost in profiles before this short-circuit landed).
    """
    needs_context = any(s.condition for s in matched_allows) or any(
        s.condition for s in matched_denies
    )
    if needs_context:
        context = (
            context_factory()
            if callable(context_factory) else context_factory
        )
    else:
        context = _BLANK_CONTEXT
    # 1. Denies. Only TRUE denies survive bias; UNKNOWN denies drop.
    deny_sources = _collect_clean_denies(matched_denies, context)
    if deny_sources:
        return StatementResolutionResult(
            allowed=False,
            denied=True,
            deny_sources=deny_sources,
        )

    # 2. Clean-allow short-circuit: any allow with no Condition is
    # unconditional. Skip evaluating other allow conditions.
    unconditional_sources = [
        stmt.source for stmt in matched_allows if not stmt.condition
    ]
    if unconditional_sources:
        return StatementResolutionResult(
            allowed=True,
            allow_sources=unconditional_sources,
        )

    # 3. Resolve allow conditions.
    clean_allow_sources: list[str] = []
    conditional: list[MatchedStatement] = []
    for stmt in matched_allows:
        resolution = resolve_condition(stmt.condition, context)
        outcome = apply_condition_bias("Allow", resolution)
        if outcome is Outcome.RETAIN_CLEAN:
            clean_allow_sources.append(stmt.source)
        elif outcome is Outcome.RETAIN_CONDITIONAL:
            conditional.append(stmt)
        # Outcome.DISCARD: drop silently.

    # 4. Decision.
    if clean_allow_sources:
        return StatementResolutionResult(
            allowed=True,
            allow_sources=clean_allow_sources,
        )
    if conditional:
        return StatementResolutionResult(
            allowed=True,
            allow_sources=[stmt.source for stmt in conditional],
            conditions=[
                # MyPy: stmt.condition is non-None here because resolve
                # returned UNKNOWN for these (None resolves TRUE -> clean).
                dict(stmt.condition) for stmt in conditional if stmt.condition
            ],
        )
    return StatementResolutionResult(allowed=False)


def _collect_clean_denies(
    matched_denies: Sequence[MatchedStatement],
    context: PolicyVariableContext,
) -> list[str]:
    sources: list[str] = []
    for stmt in matched_denies:
        cond = stmt.condition
        # Fast path for unconditional denies (the common case): no need
        # to enter resolve_condition + apply_condition_bias.
        if not cond:
            sources.append(stmt.source)
            continue
        if resolve_condition(cond, context) is Resolution.TRUE:
            sources.append(stmt.source)
    return sources
