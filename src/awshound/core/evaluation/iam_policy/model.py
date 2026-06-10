"""Data types for the IAM policy engine.

These are our own shapes (not iam-ape's): a ``Grant`` bundles a set of actions
that share one (resource, condition, source) — wildcard actions are never fanned
out into one row per action. ``EffectivePermissions`` is already indexed by
action for query.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Effect(Enum):
    ALLOW = "Allow"
    DENY = "Deny"


@dataclass(frozen=True, slots=True)
class Grant:
    """One bundled (action-set, resource, condition) unit from a compiled policy."""

    actions: frozenset[str]
    resource: str | None
    not_resource: str | None
    condition: object | None
    source: str
    effect: Effect


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    """A single policy document compiled to bundled grants (catalog-expanded)."""

    grants: tuple[Grant, ...]


@dataclass(frozen=True, slots=True)
class EffectiveStatement:
    """A bundled statement in a principal's effective permissions (pattern-based)."""

    actions: frozenset[str]
    resource: str | None
    not_resource: str | None
    condition: object | None
    source: str


@dataclass(slots=True)
class EffectivePermissions:
    """A principal's effective permissions, indexed by action for query.

    The same ``EffectiveStatement`` may appear under multiple action keys.

    ``allow_by_action`` / ``deny_by_action`` are the final, ceiling-baked indexes
    the query layer resolves. The remaining indexes are kept *separately* so the
    deny *cause* is recoverable at query time without a second evaluation pass:
    ``identity_allow_by_action`` is what the identity policies alone granted
    (pre-ceiling), and the guardrail indexes are each guardrail's own permitted
    set (boundary as-is; SCP/RCP intersected across their levels). When a query
    is denied, comparing these tells boundary/SCP clips apart from implicit deny.
    """

    allow_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    deny_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    identity_allow_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    boundary_allow_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    scp_allow_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    rcp_allow_by_action: dict[str, list[EffectiveStatement]] = field(default_factory=dict)
    # Which guardrails were actually applied — needed so an *absent* guardrail
    # (empty permitted set) is not mistaken for one that blocks everything.
    has_boundary: bool = False
    has_scp: bool = False
    has_rcp: bool = False
