"""Effect-aware bias for applying a Resolution to a policy statement.

This is the single place where the attacker-favorable bias rule lives.
Every condition-aware evaluator (identity, trust, S3, Lambda, KMS) routes
through ``apply_condition_bias`` so the rule cannot drift across call
sites.
"""

from __future__ import annotations

import enum

from awshound.core.evaluation.conditions.resolution import Resolution


class Outcome(enum.Enum):
    """What to do with a statement after its Condition has been resolved."""

    DISCARD = "discard"
    RETAIN_CLEAN = "retain_clean"
    RETAIN_CONDITIONAL = "retain_conditional"


def apply_condition_bias(effect: str, resolution: Resolution) -> Outcome:
    """Decide a statement's fate given its effect and condition resolution.

    Attack-path bias: UNKNOWN allows are retained as conditional, UNKNOWN
    denies are discarded (an attacker is assumed to avoid triggering an
    unknowable deny gate).
    """
    if effect == "Allow":
        if resolution is Resolution.TRUE:
            return Outcome.RETAIN_CLEAN
        if resolution is Resolution.FALSE:
            return Outcome.DISCARD
        return Outcome.RETAIN_CONDITIONAL

    if effect == "Deny":
        if resolution is Resolution.TRUE:
            return Outcome.RETAIN_CLEAN
        # FALSE or UNKNOWN — drop the deny.
        return Outcome.DISCARD

    raise ValueError(f"Unknown statement Effect: {effect!r}")
