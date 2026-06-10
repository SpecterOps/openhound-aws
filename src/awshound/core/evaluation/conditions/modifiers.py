"""IfExists modifier and ForAnyValue / ForAllValues quantifiers.

These compose around the atom operators in ``operators.py``. They are
intentionally agnostic to which atom is wrapped — the same quantifier
works for ``StringEquals``, ``ArnLike``, etc.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from awshound.core.evaluation.conditions.resolution import (
    Resolution,
    kleene_and_all,
    kleene_or_any,
)

AtomFn = Callable[[list[Any], Any], Resolution]


def if_exists(atom: AtomFn, policy_values: list[Any], context_value: Any) -> Resolution:
    """Wrap an atom: if the context key is absent, return TRUE.

    AWS semantics for the ``*IfExists`` operator suffix: a missing key
    is treated as satisfying the condition.
    """
    if context_value is None:
        return Resolution.TRUE
    return atom(policy_values, context_value)


def for_any_value(
    atom: AtomFn,
    policy_values: list[Any],
    context_values: Sequence[Any],
) -> Resolution:
    """At least one ``context_values`` entry satisfies the atom.

    Empty context -> FALSE (OR over the empty set).
    """
    return kleene_or_any(atom(policy_values, v) for v in context_values)


def for_all_values(
    atom: AtomFn,
    policy_values: list[Any],
    context_values: Sequence[Any],
) -> Resolution:
    """Every ``context_values`` entry satisfies the atom.

    Empty context -> TRUE (AND over the empty set). This is the AWS
    vacuous-truth rule and is a known privesc footgun: callers must
    only invoke ``for_all_values`` with a context they *know* is empty
    (e.g. a principal with zero matching tags) — never with an
    unknowable multi-valued key, which the key resolver short-circuits
    to UNKNOWN before reaching this layer.
    """
    return kleene_and_all(atom(policy_values, v) for v in context_values)
