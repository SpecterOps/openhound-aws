"""Top-level Condition-block walker.

Single entry point: :func:`resolve_condition` resolves a Condition dict
to a tristate :class:`Resolution`.

Composition rules (Kleene three-valued logic):

- Multiple operators in one Condition block -> AND.
- Multiple keys under one operator -> AND.
- Multiple policy values for one key -> OR (handled inside the atom).
- Multi-valued context against a non-quantified operator -> auto-promotes
  to ``ForAnyValue`` (matches AWS semantics).

The walker does not embed bias. Callers apply :func:`apply_condition_bias`
to the returned ``Resolution`` to decide statement fate.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awshound.core.evaluation.conditions import operators as ops
from awshound.core.evaluation.conditions.key_resolver import (
    KeyState,
    resolve_key,
)
from awshound.core.evaluation.conditions.modifiers import (
    for_all_values,
    for_any_value,
)
from awshound.core.evaluation.conditions.resolution import (
    Resolution,
    kleene_and_all,
    kleene_not,
)
from awshound.core.evaluation.policy_variables import (
    PolicyVariableContext,
    substitute_in_string,
)

AtomFn = Callable[[list[Any], Any], Resolution]


# Maps an operator name to its base atom and whether the operator
# inverts the atom's result. Names are case-sensitive — AWS treats
# them that way in policy documents.
_OPERATOR_TABLE: dict[str, tuple[AtomFn, bool]] = {
    "StringEquals": (ops.string_equals, False),
    "StringNotEquals": (ops.string_equals, True),
    "StringEqualsIgnoreCase": (ops.string_equals_ignore_case, False),
    "StringNotEqualsIgnoreCase": (ops.string_equals_ignore_case, True),
    "StringLike": (ops.string_like, False),
    "StringNotLike": (ops.string_like, True),
    "ArnEquals": (ops.arn_equals, False),
    "ArnNotEquals": (ops.arn_equals, True),
    "ArnLike": (ops.arn_like, False),
    "ArnNotLike": (ops.arn_like, True),
    "Bool": (ops.bool_op, False),
    "Null": (ops.null_op, False),
    "NumericEquals": (ops.numeric_equals, False),
    "NumericNotEquals": (ops.numeric_equals, True),
    "DateEquals": (ops.date_equals, False),
    "DateNotEquals": (ops.date_equals, True),
    "IpAddress": (ops.ip_address, False),
    "NotIpAddress": (ops.ip_address, True),
}


# Range / binary operators kept out of v1. They are almost always paired
# with unknowable keys (``aws:CurrentTime``) so they would short-circuit
# to UNKNOWN at the resolver level anyway. Listing them explicitly
# avoids a silent treat-as-unknown-key when the key happens to be
# something we *do* have populated.
_UNSUPPORTED_OPERATORS = frozenset(
    {
        "NumericLessThan",
        "NumericLessThanEquals",
        "NumericGreaterThan",
        "NumericGreaterThanEquals",
        "DateLessThan",
        "DateLessThanEquals",
        "DateGreaterThan",
        "DateGreaterThanEquals",
        "BinaryEquals",
    }
)


def resolve_condition(
    condition: dict[str, Any] | None, context: PolicyVariableContext,
) -> Resolution:
    """Resolve a Condition block to a tristate Resolution.

    No module-level memoization on purpose. An earlier version cached
    by ``(id(context), hash(condition))`` but ``id(context)`` is unsafe
    as a cache key: when a ``PolicyVariableContext`` is GC'd, Python
    can reuse its memory address for a fresh context, and the cache
    silently returns the previous resolution. This caused
    non-deterministic edge counts across back-to-back runs (one extra
    or missing conditional-allow per run, depending on which context
    was at the colliding address). Removing the cache restored
    determinism with a negligible performance cost — condition
    resolution showed at ~30 samples in profile.collapsed, well under
    1% of CPU. If reintroduced, the cache MUST either: (a) live on
    AccountDataStore so its lifetime is tied to the contexts it
    references, or (b) hold strong refs to the context objects so
    their ids can't be reused.
    """
    if not condition:
        return Resolution.TRUE
    return kleene_and_all(
        _resolve_operator(op_name, key_value_map, context)
        for op_name, key_value_map in condition.items()
    )


def _resolve_operator(
    operator_name: str,
    key_value_map: Any,
    context: PolicyVariableContext,
) -> Resolution:
    """Resolve one operator entry. Keys under one operator are AND'd."""
    if not isinstance(key_value_map, dict):
        return Resolution.UNKNOWN

    quantifier, name_after_quantifier = _strip_quantifier(operator_name)
    base_op, if_exists = _strip_if_exists(name_after_quantifier)

    if base_op in _UNSUPPORTED_OPERATORS:
        return Resolution.UNKNOWN

    table_entry = _OPERATOR_TABLE.get(base_op)
    if table_entry is None:
        return Resolution.UNKNOWN

    atom_fn, negated = table_entry

    return kleene_and_all(
        _resolve_key(
            key, _to_list(policy_values), atom_fn, negated, if_exists,
            quantifier, context,
        )
        for key, policy_values in key_value_map.items()
    )


def _resolve_key(
    key: str,
    policy_values: list[Any],
    atom_fn: AtomFn,
    negated: bool,
    if_exists: bool,
    quantifier: str | None,
    context: PolicyVariableContext,
) -> Resolution:
    """Resolve one (key, policy_values) pair."""
    # Null inspects key presence directly rather than comparing values,
    # so it bypasses the standard atom dispatch.
    if atom_fn is ops.null_op:
        return _resolve_null(key, policy_values, context)

    # Substitute ${...} policy variables in each policy value before
    # the atom compares against context. ``aws:PrincipalTag/Team =
    # ${aws:RequestTag/Team}`` for example must resolve the variable
    # first; comparing the literal string against the principal-tag
    # value would always yield FALSE. An unresolvable variable
    # collapses the operator to UNKNOWN — attacker bias then retains
    # the allow as conditional rather than incorrectly dropping it.
    substituted: list[Any] = []
    for v in policy_values:
        if isinstance(v, str) and "${" in v:
            sub = substitute_in_string(v, context, variables_enabled=True)
            if sub is None:
                return Resolution.UNKNOWN
            substituted.append(sub)
        else:
            substituted.append(v)
    policy_values = substituted

    key_resolution = resolve_key(key, context)

    if key_resolution.state is KeyState.UNKNOWN:
        # IfExists doesn't help: it short-circuits on known absence, not
        # on data we lack.
        return Resolution.UNKNOWN

    if key_resolution.state is KeyState.ABSENT:
        if if_exists:
            # AWS: IfExists with absent key is trivially TRUE.
            # Negation does not apply because the operator was never
            # evaluated.
            return Resolution.TRUE
        if quantifier == "ForAllValues":
            # Vacuous TRUE: ForAllValues over the empty set.
            r = Resolution.TRUE
        elif quantifier == "ForAnyValue":
            # OR over empty set is FALSE.
            r = Resolution.FALSE
        else:
            r = atom_fn(policy_values, None)
        return kleene_not(r) if negated else r

    # KeyState.PRESENT.
    context_values = key_resolution.values
    if quantifier == "ForAllValues":
        r = for_all_values(atom_fn, policy_values, context_values)
    elif quantifier == "ForAnyValue" or len(context_values) > 1:
        # Bare operator on multi-valued context auto-promotes to ForAnyValue.
        r = for_any_value(atom_fn, policy_values, context_values)
    else:
        r = atom_fn(policy_values, context_values[0])
    return kleene_not(r) if negated else r


def _resolve_null(
    key: str,
    policy_values: list[Any],
    context: PolicyVariableContext,
) -> Resolution:
    """Null operator: tests whether the key is absent from context."""
    key_resolution = resolve_key(key, context)
    if key_resolution.state is KeyState.UNKNOWN:
        return Resolution.UNKNOWN
    is_absent = key_resolution.state is KeyState.ABSENT
    # Null:true asserts the key is absent; Null:false asserts it is present.
    expecting_absent_values = {
        ops._string_of(v).lower() for v in policy_values
    }
    expecting_absent = "true" in expecting_absent_values
    return Resolution.TRUE if expecting_absent == is_absent else Resolution.FALSE


def _strip_quantifier(name: str) -> tuple[str | None, str]:
    """Split a ``ForAnyValue:`` / ``ForAllValues:`` prefix from an operator."""
    if name.startswith("ForAnyValue:"):
        return "ForAnyValue", name[len("ForAnyValue:") :]
    if name.startswith("ForAllValues:"):
        return "ForAllValues", name[len("ForAllValues:") :]
    return None, name


def _strip_if_exists(name: str) -> tuple[str, bool]:
    """Split a trailing ``IfExists`` modifier from an operator name."""
    if name.endswith("IfExists"):
        return name[: -len("IfExists")], True
    return name, False


def _to_list(value: Any) -> list[Any]:
    """Coerce policy_values to a list. IAM allows a single value or a list."""
    if isinstance(value, list):
        return value
    return [value]
