"""Compressed permission cache: principal-deduplicated, statement-bundled.

The cache iam-ape's ``PermissionsContainer`` is fanned out per-action; for a
statement like ``Allow [s3:Get*, s3:Put*], Resource: bucket/*``, iam-ape emits
N ``Action`` rows that share ``(resource, not_resource, condition, source)``.
This module collapses those into one ``Statement`` per logical row, with the
action names as a ``frozenset``. The compression is lossless: every Action
returnable from a query through the bundled shape matches what iam-ape would
have returned.

A future step adds pre-resolution of resource patterns against a known ARN
universe (``matched_arns``), with a fallback to runtime regex matching when
the pattern contains policy variables. The data shape is forward-compatible:
``matched_arns`` / ``excluded_arns`` are unset (None) today; the
``fallback_*`` fields carry the raw pattern.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pyroaring import BitMap

from awshound.core.evaluation.policy_variables import has_policy_variables
from awshound.core.evaluation.trust_policy import arn_pattern_to_regex

if TYPE_CHECKING:
    from awshound.core.evaluation.iam_policy.model import EffectivePermissions
    from awshound.core.models.account_data import AccountDataStore


@dataclass(frozen=True, slots=True)
class Statement:
    """A bundled policy statement post-iam-ape expansion.

    Multiple actions sharing the same (resource, not_resource, condition,
    source) collapse into one Statement. Equality and hashing are based on
    all fields, so identical Statements across principals can be interned.

    Resource matching has two paths:
    - Pre-resolved (future): ``matched_arns`` / ``excluded_arns`` carry the
      concrete set of ARNs the pattern resolved to at compress time. Fast
      path: ``target in matched_arns``.
    - Fallback (current default): ``fallback_resource`` / ``fallback_not_resource``
      carry the original pattern string for runtime regex matching.

    ``is_universal=True`` is a sentinel for ``Resource: "*"`` — saves
    materialising a set the size of the entire universe.
    """

    actions: frozenset[str]
    condition: object | None
    source: str
    # F3: matched_arns / excluded_arns are roaring bitmaps of int ids from
    # the store's ARN→int index. Drops per-pattern memory from ~80 bytes/ARN
    # (interned string ref + dict slot) to ~4 bytes/ARN (bitmap int). For
    # broad patterns like "all S3 buckets in the org", this is a ~50× win.
    matched_arns: BitMap | None = None
    excluded_arns: BitMap | None = None
    # ``fallback_resource`` / ``fallback_not_resource`` are ALWAYS kept
    # alongside any pre-resolved sets, NOT just when policy vars prevent
    # resolution. Two cases need the fallback path even when matched_arns is
    # populated: (a) a query whose target_arn is itself a wildcard pattern
    # (e.g. "arn:aws:sts::*:federated-user/*") won't be a member of any
    # pre-resolved set, and (b) cross-account / synthetic targets that
    # weren't in the universe when compress ran. Storing the original
    # pattern adds ~tens of bytes per Statement; cheaper than getting the
    # answer wrong.
    fallback_resource: str | None = None
    fallback_not_resource: str | None = None
    is_universal: bool = False


@dataclass(slots=True)
class CompressedPermissions:
    """Per-principal permissions in the bundled Statement form.

    ``allow_by_action`` and ``deny_by_action`` are indexes for fast lookup:
    ``allow_by_action[action]`` returns every Statement that grants ``action``
    (typically a small list). The same Statement object can appear under
    multiple action keys (because Statements bundle multiple actions).

    iam-ape's ``ineffective_permissions`` is intentionally dropped — no
    consumer in AWSHound reads it.
    """

    allow_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    deny_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    # Deny-cause indexes (see EffectivePermissions): consulted only on the deny
    # path to attribute a denial to an implicit deny vs a boundary/SCP/RCP clip.
    identity_allow_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    boundary_allow_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    scp_allow_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    rcp_allow_by_action: dict[str, list[Statement]] = field(default_factory=dict)
    has_boundary: bool = False
    has_scp: bool = False
    has_rcp: bool = False


def compress_effective(
    effective: EffectivePermissions,
    universe: frozenset[str] | None = None,
    store: AccountDataStore | None = None,
) -> CompressedPermissions:
    """Adapt the in-house engine's :class:`EffectivePermissions` into the
    bitmap-backed query form. The engine already bundles actions per statement,
    so this only wraps each ``EffectiveStatement`` in a store-resolved
    :class:`Statement` (the GPL-free counterpart of :func:`compress`).
    """
    return CompressedPermissions(
        allow_by_action=_bundle_effective(effective.allow_by_action, universe, store),
        deny_by_action=_bundle_effective(effective.deny_by_action, universe, store),
        identity_allow_by_action=_bundle_effective(
            effective.identity_allow_by_action, universe, store
        ),
        boundary_allow_by_action=_bundle_effective(
            effective.boundary_allow_by_action, universe, store
        ),
        scp_allow_by_action=_bundle_effective(effective.scp_allow_by_action, universe, store),
        rcp_allow_by_action=_bundle_effective(effective.rcp_allow_by_action, universe, store),
        has_boundary=effective.has_boundary,
        has_scp=effective.has_scp,
        has_rcp=effective.has_rcp,
    )


def _bundle_effective(by_action, universe, store):  # type: ignore[no-untyped-def]
    """Wrap each engine ``EffectiveStatement`` in a bitmap-resolved ``Statement``,
    preserving the "same statement object under each of its actions" property.
    """
    stmt_by_eff: dict[int, Statement] = {}
    out: dict[str, list[Statement]] = defaultdict(list)
    for action, eff_statements in by_action.items():
        for eff in eff_statements:
            built = stmt_by_eff.get(id(eff))
            if built is None:
                built = _make_statement(
                    actions=eff.actions,
                    resource=eff.resource,
                    not_resource=eff.not_resource,
                    condition=eff.condition,
                    source=eff.source,
                    universe=universe,
                    store=store,
                )
                stmt_by_eff[id(eff)] = built
            out[action].append(built)
    return dict(out)


def _resolve_to_bitmap(pattern, universe, store):  # type: ignore[no-untyped-def]
    """Get the BitMap of int ids for ARNs matching *pattern*.

    Delegates to the store's memoised resolver — many statements across
    fingerprints share the same resource pattern, so this avoids re-scanning
    the entire universe per Statement. The *universe* parameter is kept for
    backward-compat with the no-store path; ignored when store is provided.
    """
    if store is not None and hasattr(store, "resolve_pattern_to_bitmap"):
        return store.resolve_pattern_to_bitmap(pattern)
    # Fallback path for callers that don't provide a store (rare; mostly tests).
    regex = arn_pattern_to_regex(pattern)
    bm = BitMap()
    for arn in universe:
        if regex.match(arn):
            bm.add(hash(arn) & 0x7FFFFFFF)  # synthetic id; only for fallback
    return bm


def _make_statement(
    *,
    actions: frozenset[str],
    resource: str | None,
    not_resource: str | None,
    condition,  # type: ignore[no-untyped-def]
    source: str,
    universe: frozenset[str] | None,
    store: AccountDataStore | None,
) -> Statement:
    """Build a Statement, pre-resolving resource/not_resource against universe
    when possible (no policy vars, universe + store provided)."""
    is_universal = resource == "*"

    matched_arns = None
    fallback_resource: str | None = None
    if not is_universal and resource is not None:
        # Always keep the pattern for the regex fallback path; pre-resolve
        # an optimisation bitmap when no policy vars + store provided.
        fallback_resource = resource
        if (
            universe is not None
            and store is not None
            and not has_policy_variables(resource)
        ):
            matched_arns = _resolve_to_bitmap(resource, universe, store)

    excluded_arns = None
    fallback_not_resource: str | None = None
    if not_resource is not None:
        fallback_not_resource = not_resource
        if (
            universe is not None
            and store is not None
            and not has_policy_variables(not_resource)
        ):
            excluded_arns = _resolve_to_bitmap(not_resource, universe, store)

    return Statement(
        actions=actions,
        condition=condition,
        source=source,
        matched_arns=matched_arns,
        excluded_arns=excluded_arns,
        fallback_resource=fallback_resource,
        fallback_not_resource=fallback_not_resource,
        is_universal=is_universal,
    )
