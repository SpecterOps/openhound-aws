"""Cache-build partial resolution of policy statement conditions.

Resolves conditions that depend only on **account-scoped** context at
cache build time. Account-scoped means values derivable from the
fingerprint inputs (entity_type, account_id, organization
membership) — these are constant across all principals sharing a
cache entry, so pre-resolving them is fingerprint-safe.

Identity-scoped keys (``aws:PrincipalArn``, ``aws:PrincipalTag/*``,
``aws:userid``, ``aws:username``) vary per principal sharing a
fingerprint and therefore cannot be pre-resolved at cache build —
Strategy (α) from the design plan. Resource-scoped keys depend on the
per-query target and unknowable keys depend on runtime context; both
also defer to query time.

The "all or nothing" rule (Q2 of the design plan): a condition is
pre-resolved only if **every** key it references is account-scoped.
Mixed conditions are kept verbatim. This avoids a second condition
shape (a partial residual) which would be exactly the Convention #12
two-channel trap.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from awshound.core.evaluation.conditions.bias import (
    Outcome,
    apply_condition_bias,
)
from awshound.core.evaluation.conditions.condition_evaluator import (
    resolve_condition,
)
from awshound.core.evaluation.policy_variables import PolicyVariableContext

# Keys that depend purely on the fingerprint inputs. Conditions
# referencing only these are safe to pre-resolve at cache build.
_ACCOUNT_SCOPED_KEYS = frozenset(
    {
        "aws:principalaccount",
        "aws:principalorgid",
        "aws:principalorgpaths",
    }
)


def build_account_scoped_context(
    *,
    principal_account: str,
    org_id: str | None,
    org_paths: str | None,
) -> PolicyVariableContext:
    """Build a PolicyVariableContext with only fingerprint-stable values.

    All other keys (identity tags, resource tags, principal ARN,
    userid/username, unknowable runtime keys) will resolve to UNKNOWN
    against this context because the corresponding ``*_known`` flags
    are False and the ``values`` dict is restricted.
    """
    values: dict[str, str] = {"aws:principalaccount": principal_account}
    if org_id:
        values["aws:principalorgid"] = org_id
    if org_paths:
        values["aws:principalorgpaths"] = org_paths

    return PolicyVariableContext(
        values=values,
        principal_tags={},
        resource_tags={},
        # Identity- and resource-scoped flags are False: the resolver
        # returns UNKNOWN for any key it would have routed through the
        # metadata or tag dicts, so cache-build can't accidentally
        # pre-resolve identity-scoped conditions.
        principal_known=False,
        resource_known=False,
        org_data_known=org_id is not None or org_paths is not None,
    )


def is_account_scoped_condition(condition: Mapping[str, Any] | None) -> bool:
    """Return True iff every key in *condition* is account-scoped.

    Only such conditions are safe to pre-resolve at cache build under
    strategy (α). Mixed or identity/resource-scoped conditions stay
    verbatim for query-time resolution.
    """
    if not condition:
        return False
    for operator_block in condition.values():
        if not isinstance(operator_block, dict):
            return False
        for key in operator_block:
            if key.lower() not in _ACCOUNT_SCOPED_KEYS:
                return False
    return True


def resolve_at_cache_build(
    condition: dict[str, Any] | None,
    context: PolicyVariableContext,
    effect: str,
) -> CacheBuildOutcome:
    """Decide a statement's fate at cache build.

    Returns one of:

    - ``CacheBuildOutcome.DROP``: condition resolved FALSE under bias —
      drop the statement.
    - ``CacheBuildOutcome.STRIP``: condition resolved TRUE — keep the
      statement with ``condition=None``.
    - ``CacheBuildOutcome.KEEP_VERBATIM``: condition is not account-
      scoped, or resolved UNKNOWN — keep verbatim for query time.
    """
    if condition is None:
        return CacheBuildOutcome.STRIP  # Already clean.

    if not is_account_scoped_condition(condition):
        return CacheBuildOutcome.KEEP_VERBATIM

    resolution = resolve_condition(condition, context)
    outcome = apply_condition_bias(effect, resolution)
    if outcome is Outcome.DISCARD:
        return CacheBuildOutcome.DROP
    if outcome is Outcome.RETAIN_CLEAN:
        return CacheBuildOutcome.STRIP
    # RETAIN_CONDITIONAL is unexpected here because account-scoped
    # conditions over a fully-populated account context never produce
    # UNKNOWN. Defensive: keep verbatim.
    return CacheBuildOutcome.KEEP_VERBATIM


class CacheBuildOutcome:
    """Sentinels for what cache-build should do with a statement."""

    DROP = "drop"
    STRIP = "strip"
    KEEP_VERBATIM = "keep_verbatim"


def filter_statements_inplace(
    statements_by_action: dict[str, list[Any]],
    context: PolicyVariableContext,
    effect: str,
) -> None:
    """Apply cache-build resolution to every Statement in-place.

    Walks the ``{action: [Statement, ...]}`` dict and rewrites each
    Statement list:

    - DROP outcomes remove the Statement entirely.
    - STRIP outcomes replace the Statement's ``condition`` with None.
    - KEEP_VERBATIM outcomes leave the Statement untouched.

    An action key whose list becomes empty after filtering is removed
    from the dict.

    ``compress()`` interns Statement objects across action keys — an
    admin's ``Allow Action: *`` produces a single Statement referenced
    from ~10k action entries. Resolving the same Statement once per
    action would be O(actions × shared) wasted work; the per-Statement
    cache keyed by ``id(stmt)`` makes this O(unique_statements).
    """
    # Cache outcomes per unique Statement (by identity, since
    # compress() shares instances). Also cache the stripped replacement
    # so we don't reconstruct it on every action key that referenced
    # the same Statement.
    decisions: dict[int, tuple[str, Any]] = {}
    empty_keys: list[str] = []
    for action, statements in statements_by_action.items():
        kept: list[Any] = []
        for stmt in statements:
            stmt_id = id(stmt)
            cached = decisions.get(stmt_id)
            if cached is None:
                outcome = resolve_at_cache_build(
                    stmt.condition if stmt.condition else None,
                    context,
                    effect,
                )
                if outcome is CacheBuildOutcome.STRIP and stmt.condition is not None:
                    replacement = _strip_condition(stmt)
                else:
                    replacement = stmt
                decisions[stmt_id] = (outcome, replacement)
                cached = decisions[stmt_id]
            outcome, replacement = cached
            if outcome is CacheBuildOutcome.DROP:
                continue
            kept.append(replacement)
        if not kept:
            empty_keys.append(action)
        else:
            statements_by_action[action] = kept
    for action in empty_keys:
        del statements_by_action[action]


def _strip_condition(stmt: Any) -> Any:
    """Return a copy of *stmt* with ``condition=None``.

    Statement objects use ``__slots__`` so direct mutation is fine, but
    the same Statement may be interned across action keys — we must not
    mutate a shared instance. Build a replacement object.
    """
    from awshound.core.evaluation.compressed_permissions import Statement

    return Statement(
        actions=stmt.actions,
        condition=None,
        source=stmt.source,
        matched_arns=stmt.matched_arns,
        excluded_arns=stmt.excluded_arns,
        fallback_resource=stmt.fallback_resource,
        fallback_not_resource=stmt.fallback_not_resource,
        is_universal=stmt.is_universal,
    )


def _all_action_keys(*dicts: Iterable[str]) -> set[str]:
    """Union of action keys across multiple dicts (used by tests)."""
    out: set[str] = set()
    for d in dicts:
        out.update(d)
    return out
