"""Tristate Resolution and Kleene logic operations."""

from __future__ import annotations

import enum
from collections.abc import Iterable


class Resolution(enum.Enum):
    """Tristate result of evaluating a Condition (block, key, or value).

    UNKNOWN means the evaluator could not statically determine the
    outcome — typically because a required context key is unknowable
    (e.g. ``aws:SourceIp``) or because the relevant data was not
    ingested.
    """

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


def kleene_and(a: Resolution, b: Resolution) -> Resolution:
    """Three-valued AND. FALSE dominates; UNKNOWN beats TRUE."""
    if a is Resolution.FALSE or b is Resolution.FALSE:
        return Resolution.FALSE
    if a is Resolution.UNKNOWN or b is Resolution.UNKNOWN:
        return Resolution.UNKNOWN
    return Resolution.TRUE


def kleene_or(a: Resolution, b: Resolution) -> Resolution:
    """Three-valued OR. TRUE dominates; UNKNOWN beats FALSE."""
    if a is Resolution.TRUE or b is Resolution.TRUE:
        return Resolution.TRUE
    if a is Resolution.UNKNOWN or b is Resolution.UNKNOWN:
        return Resolution.UNKNOWN
    return Resolution.FALSE


def kleene_not(value: Resolution) -> Resolution:
    """Three-valued NOT. UNKNOWN is its own negation."""
    if value is Resolution.TRUE:
        return Resolution.FALSE
    if value is Resolution.FALSE:
        return Resolution.TRUE
    return Resolution.UNKNOWN


def kleene_and_all(values: Iterable[Resolution]) -> Resolution:
    """AND over an iterable. Empty iterable -> TRUE (identity)."""
    result = Resolution.TRUE
    for v in values:
        if v is Resolution.FALSE:
            return Resolution.FALSE
        if v is Resolution.UNKNOWN:
            result = Resolution.UNKNOWN
    return result


def kleene_or_any(values: Iterable[Resolution]) -> Resolution:
    """OR over an iterable. Empty iterable -> FALSE (identity)."""
    result = Resolution.FALSE
    for v in values:
        if v is Resolution.TRUE:
            return Resolution.TRUE
        if v is Resolution.UNKNOWN:
            result = Resolution.UNKNOWN
    return result
