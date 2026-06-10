"""The IAM policy engine: compile policy documents into bundled grants and
combine a principal's policies into queryable effective permissions.

Independent of AWSHound; depends only on the action catalog.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from awshound.core.evaluation.iam_policy.catalog import ActionCatalog
from awshound.core.evaluation.iam_policy.model import (
    CompiledPolicy,
    Effect,
    EffectivePermissions,
    EffectiveStatement,
    Grant,
)
from awshound.core.evaluation.iam_policy.normalize import (
    normalize_condition,
    normalize_policy,
)
from awshound.core.evaluation.iam_policy.resource_pattern import DISJOINT as _RP_DISJOINT
from awshound.core.evaluation.iam_policy.resource_pattern import intersect as _rp_intersect


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# Sentinel for "resource patterns are disjoint — no overlap".
_EMPTY = object()


def _allow_grants(policies: Sequence[CompiledPolicy]) -> list[Grant]:
    return [g for cp in policies for g in cp.grants if g.effect is Effect.ALLOW]


def _deny_grants(policies: Sequence[CompiledPolicy]) -> list[Grant]:
    return [g for cp in policies for g in cp.grants if g.effect is Effect.DENY]


def _conjoin_conditions(a: object | None, b: object | None) -> object | None:
    """Conjoin two IAM Condition blocks — the result requires *both* to hold.

    Exact when the two conditions constrain different operator/key pairs (the
    realistic identity-vs-ceiling case): different operators and different keys
    within an operator are already ANDed by AWS, so merging the dicts is the
    conjunction. A same-operator-and-key collision unions the value lists (OR),
    which is an over-approximation — but still strictly tighter than the previous
    behavior of dropping the ceiling's condition entirely, and such collisions do
    not occur between an identity grant and its boundary/SCP in practice.
    """
    if a is None:
        return b
    if b is None:
        return a
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return a
    # Deep-copy a's value lists so we never mutate a cached compiled policy.
    merged: dict[str, object] = {
        op: ({k: list(v) for k, v in kv.items()} if isinstance(kv, dict) else kv)
        for op, kv in a.items()
    }
    for op, kv in b.items():
        if not isinstance(kv, dict):
            merged.setdefault(op, kv)
            continue
        dst = merged.get(op)
        if not isinstance(dst, dict):
            merged[op] = {k: list(v) for k, v in kv.items()}
            continue
        for key, values in kv.items():
            if key in dst:
                for val in values:
                    if val not in dst[key]:
                        dst[key].append(val)
            else:
                dst[key] = list(values)
    return merged


def _intersect_patterns(a: str, b: str) -> str | object:
    """Intersect two resource patterns, returning the exact intersection glob, or
    ``_EMPTY`` if they share no resource. Delegates to the resource-pattern
    algebra, which is exact for partial overlaps (``a/b*`` ∩ ``a/*c`` = ``a/b*c``),
    not just containment."""
    result = _rp_intersect(a, b)
    return _EMPTY if result is _RP_DISJOINT else result


class IamPolicyEngine:
    """Compile and combine IAM identity policies into effective permissions."""

    def __init__(self, catalog: ActionCatalog) -> None:
        self._catalog = catalog

    def normalize(self, doc: Mapping[str, Any]) -> dict[str, Any]:
        """Canonicalize a policy document (delegates to :func:`normalize_policy`)."""
        return normalize_policy(doc)

    def compile(self, doc: Mapping[str, Any], *, source: str) -> CompiledPolicy:
        """Compile one policy document into bundled, catalog-expanded grants."""
        grants: list[Grant] = []
        for index, statement in enumerate(_as_list(doc.get("Statement"))):
            effect = Effect.ALLOW if statement.get("Effect") == "Allow" else Effect.DENY
            frozen = frozenset(self._statement_actions(statement))
            sid = statement.get("Sid") or str(index)
            stmt_source = f"{source}/{sid}"
            condition = normalize_condition(statement.get("Condition"))
            for resource, not_resource in self._statement_resources(statement):
                grants.append(
                    Grant(
                        actions=frozen,
                        resource=resource,
                        not_resource=not_resource,
                        condition=condition,
                        source=stmt_source,
                        effect=effect,
                    )
                )
        return CompiledPolicy(tuple(grants))

    def _statement_actions(self, statement: Mapping[str, Any]) -> set[str]:
        """The action set a statement names — directly (``Action``) or as the
        catalog complement of its ``NotAction``."""
        if "Action" in statement:
            actions: set[str] = set()
            for entry in _as_list(statement["Action"]):
                actions |= self._catalog.expand(entry)
            return actions
        if "NotAction" in statement:
            excluded: set[str] = set()
            for entry in _as_list(statement["NotAction"]):
                excluded |= self._catalog.expand(entry)
            return set(self._catalog.all_actions()) - excluded
        return set()

    @staticmethod
    def _statement_resources(statement: Mapping[str, Any]) -> list[tuple[str | None, str | None]]:
        """The (resource, not_resource) pairs a statement applies to."""
        if "Resource" in statement:
            return [(resource, None) for resource in _as_list(statement["Resource"])]
        if "NotResource" in statement:
            return [(None, not_resource) for not_resource in _as_list(statement["NotResource"])]
        return [(None, None)]

    def combine(
        self,
        *,
        identity: Sequence[CompiledPolicy],
        boundary: Sequence[CompiledPolicy] | None = None,
        scp: Sequence[CompiledPolicy] | None = None,
        scp_levels: Sequence[Sequence[CompiledPolicy]] | None = None,
        rcp_levels: Sequence[Sequence[CompiledPolicy]] | None = None,
    ) -> EffectivePermissions:
        """Combine a principal's compiled policies into effective permissions.

        Identity allows/denies are indexed as-is (the query layer resolves
        allow-vs-deny per resource). The permission boundary is a *ceiling*: an
        allow survives only where the boundary also allows it, and the boundary's
        own explicit denies are added to the deny index.

        SCPs apply as a ceiling too. AWS evaluates them per attach level (root,
        each OU on the account's path, the account), requiring the action to be
        allowed at *every* level — intersection across levels, union within a
        level. Pass ``scp_levels`` (ordered, one inner sequence per level) for
        that semantics; each level is applied as a sequential ceiling, which is
        exactly the across-level intersection. ``scp`` (a flat list) is the
        single-ceiling shorthand kept for callers without hierarchy data.

        ``rcp_levels`` (Resource Control Policies) apply as a further per-level
        ceiling with the same hierarchy semantics, composed after SCPs so the
        strictest applicable guardrail wins.
        """
        identity_allows = [g for cp in identity for g in cp.grants if g.effect is Effect.ALLOW]
        allows = list(identity_allows)
        denies = [g for cp in identity for g in cp.grants if g.effect is Effect.DENY]

        if boundary:
            allows = self._apply_ceiling(allows, _allow_grants(boundary))
            denies = denies + _deny_grants(boundary)
        allows, denies = self._apply_levels(allows, denies, scp_levels, scp)
        allows, denies = self._apply_levels(allows, denies, rcp_levels, None)

        perms = EffectivePermissions()
        for grant in allows:
            self._index(perms.allow_by_action, grant)
        for grant in denies:
            self._index(perms.deny_by_action, grant)
        # Deny-cause indexes (consulted only when a query is denied): identity's
        # pre-ceiling allows, and each guardrail's own permitted set.
        for grant in identity_allows:
            self._index(perms.identity_allow_by_action, grant)
        if boundary:
            for grant in _allow_grants(boundary):
                self._index(perms.boundary_allow_by_action, grant)
        for grant in self._guardrail_permitted(scp_levels, scp):
            self._index(perms.scp_allow_by_action, grant)
        for grant in self._guardrail_permitted(rcp_levels, None):
            self._index(perms.rcp_allow_by_action, grant)
        perms.has_boundary = bool(boundary)
        perms.has_scp = bool(scp_levels or scp)
        perms.has_rcp = bool(rcp_levels)
        return perms

    def _guardrail_permitted(
        self,
        levels: Sequence[Sequence[CompiledPolicy]] | None,
        flat: Sequence[CompiledPolicy] | None,
    ) -> list[Grant]:
        """The set of grants a guardrail (SCP/RCP) permits *on its own* — the
        across-level intersection of its allow grants, independent of identity.
        Empty when the guardrail is absent (i.e. it imposes no ceiling)."""
        if levels:
            level_list = [list(level) for level in levels]
            if not level_list:
                return []
            permitted = _allow_grants(level_list[0])
            for level in level_list[1:]:
                permitted = self._apply_ceiling(permitted, _allow_grants(level))
            return permitted
        if flat:
            return _allow_grants(flat)
        return []

    @staticmethod
    def _index(target: dict[str, list[EffectiveStatement]], grant: Grant) -> None:
        statement = EffectiveStatement(
            actions=grant.actions,
            resource=grant.resource,
            not_resource=grant.not_resource,
            condition=grant.condition,
            source=grant.source,
        )
        for action in grant.actions:
            target.setdefault(action, []).append(statement)

    def _apply_levels(
        self,
        allows: list[Grant],
        denies: list[Grant],
        levels: Sequence[Sequence[CompiledPolicy]] | None,
        flat: Sequence[CompiledPolicy] | None,
    ) -> tuple[list[Grant], list[Grant]]:
        """Apply a per-level ceiling stack (intersection across levels, union
        within a level) or, failing that, a flat single-level ceiling. Each
        level's allow grants cap the surviving allows; its deny grants extend the
        deny index. Returns the updated ``(allows, denies)``."""
        if levels:
            for level in levels:
                allows = self._apply_ceiling(allows, _allow_grants(level))
                denies = denies + _deny_grants(level)
        elif flat:
            allows = self._apply_ceiling(allows, _allow_grants(flat))
            denies = denies + _deny_grants(flat)
        return allows, denies

    def _apply_ceiling(self, allows: list[Grant], ceiling: list[Grant]) -> list[Grant]:
        """Cap *allows* to what *ceiling* also permits (boundary / SCP ∩)."""
        capped: list[Grant] = []
        for grant in allows:
            for limit in ceiling:
                common = grant.actions & limit.actions
                if not common:
                    continue
                resource, not_resource = self._intersect_resource(grant, limit)
                if resource is _EMPTY:
                    continue
                capped.append(
                    Grant(
                        actions=frozenset(common),
                        resource=resource,  # type: ignore[arg-type]
                        not_resource=not_resource,
                        # A ceiling's allow may itself be conditional; the surviving
                        # grant must satisfy BOTH the identity and ceiling conditions.
                        condition=_conjoin_conditions(grant.condition, limit.condition),
                        source=grant.source,
                        effect=Effect.ALLOW,
                    )
                )
        return capped

    @staticmethod
    def _intersect_resource(grant: Grant, limit: Grant) -> tuple[str | None | object, str | None]:
        """Intersect a grant's resource constraint with a ceiling grant's.

        Each side is either a positive ``Resource`` pattern or a ``NotResource``
        exclusion (AWS treats them as mutually exclusive per statement). Returns
        the surviving ``(resource, not_resource)``; ``resource`` is ``_EMPTY``
        when the positive patterns are disjoint.
        """
        broad = (None, "*")
        g_pos, g_neg = grant.resource, grant.not_resource
        l_pos, l_neg = limit.resource, limit.not_resource

        # Ceiling imposes no constraint -> grant unchanged.
        if l_pos in broad and l_neg is None:
            return g_pos, g_neg
        # Grant unconstrained -> ceiling's constraint applies.
        if g_pos in broad and g_neg is None:
            return l_pos, l_neg
        # Both positive -> exact pattern intersection.
        if g_pos is not None and l_pos is not None:
            return _intersect_patterns(g_pos, l_pos), None
        # Grant positive, ceiling exclusion -> keep positive, carry the carve-out.
        if g_pos is not None and l_neg is not None:
            return g_pos, l_neg
        # Grant exclusion, ceiling positive -> take ceiling positive, keep carve-out.
        if g_neg is not None and l_pos is not None:
            return l_pos, g_neg
        # Both exclusions -> the union of exclusions. Representable as a single
        # NotResource only when one carve-out contains the other; otherwise keep
        # the grant's (rare; an over-approximation no worse than dropping).
        if g_neg is not None and l_neg is not None:
            if _intersect_patterns(g_neg, l_neg) == g_neg:
                return None, l_neg
            if _intersect_patterns(g_neg, l_neg) == l_neg:
                return None, g_neg
            return None, g_neg
        return g_pos, g_neg
