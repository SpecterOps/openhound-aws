"""Policy evaluation wrapper around the in-house IAM policy engine."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pyroaring import BitMap

from awshound.core.evaluation.conditions.statement_resolution import (
    resolve_matched_statements,
)
from awshound.core.evaluation.policy_variables import (
    PolicyVariableContext,
    has_policy_variables,
    resolve_policy_variables,
)
from awshound.core.evaluation.trust_evaluator import (
    TrustMatchFn as _TrustMatchFn,
)
from awshound.core.evaluation.trust_evaluator import (
    evaluate_trust_doc as _evaluate_trust_doc,
)
from awshound.core.evaluation.trust_policy import (
    arn_pattern_to_regex,
    resource_matches,
    trust_federated_matches,
    trust_principal_matches,
)
from awshound.core.models.account_data import (
    AccountDataStore,
    EntityNotFoundException,
)
from awshound.core.models.types import (
    PermissionCheckResult,
    PermissionOutcome,
    TrustCheckResult,
)

logger = logging.getLogger(__name__)


# Maps each ``arn_types`` token accepted by :meth:`PolicyEvaluator.evaluate_arn`
# to the ``AccountDataStore`` method that yields ARNs for it. Single source of
# truth for the set of valid types and how each is resolved.
_ARN_TYPE_TO_STORE_METHOD: dict[str, str] = {
    "user": "get_user_arns",
    "group": "get_group_arns",
    "role": "get_role_arns",
    "policy": "get_policy_arns",
    "custom_managed_policy": "get_custom_managed_policy_arns",
    "inline_policy": "get_inline_policy_arns",
    "instance_profile": "get_instance_profile_arns",
    "saml_provider": "get_saml_provider_arns",
    "oidc_provider": "get_oidc_provider_arns",
    "root": "get_root_arns",
    "aws_managed_policy": "get_aws_managed_policy_arns",
}
_VALID_ARN_TYPES = frozenset(_ARN_TYPE_TO_STORE_METHOD)


class PolicyEvaluator:
    """Evaluate IAM policies to determine effective permissions.

    Answers questions like "can principal X perform action Y on resource Z?"
    over the permissions computed by the in-house engine (via the store).
    """

    def __init__(self, store: AccountDataStore) -> None:
        """Initialise the evaluator with an AccountDataStore.

        Args:
            store: AccountDataStore containing GAAD data for one or more accounts.
        """
        self._store = store
        # Trust-policy state — lazy-built on first trust-related call.
        # All fields below are populated together by _ensure_trust_state(),
        # which holds _trust_cache_lock for the duration of init so concurrent
        # readers only block once. Memory cost (org-scale rough estimate):
        # ~50 MB for cached trust docs, ~5 MB for the principal int index,
        # <10 MB for per-role bitmaps (most roles trust 1-10 principals).
        self._trust_docs_cache: dict[str, Any] | None = None
        self._principal_arn_to_int: dict[str, int] | None = None
        self._int_to_principal_arn: list[str] | None = None
        self._principals_by_account_bm: dict[str, BitMap] | None = None
        self._universal_principal_bm: BitMap | None = None
        self._role_trust_bm_cache: dict[tuple[str, str], BitMap] = {}
        self._trust_cache_lock = threading.Lock()

    @property
    def store(self) -> AccountDataStore:
        """Return the underlying AccountDataStore."""
        return self._store

    def clear_cache(self) -> None:
        """Clear all cached evaluators and permissions."""
        self._store.clear_permissions_cache()
        with self._trust_cache_lock:
            self._trust_docs_cache = None
            self._principal_arn_to_int = None
            self._int_to_principal_arn = None
            self._principals_by_account_bm = None
            self._universal_principal_bm = None
            self._role_trust_bm_cache = {}

    def _ensure_trust_state(self) -> None:
        """Lazy-build the trust-doc cache, principal int index, and the
        per-account principal bitmaps. Called by every trust-related path
        before it reads any of the cached fields.

        Double-checked locking: ``_trust_docs_cache`` is set LAST and is the
        readiness signal. Concurrent readers that see it set are guaranteed
        to also see every other field populated.
        """
        if self._trust_docs_cache is not None:
            return
        with self._trust_cache_lock:
            if self._trust_docs_cache is not None:
                return
            # Fetch + build everything into LOCAL bindings; only publish to
            # self.* once all are ready, with ``_trust_docs_cache`` last.
            docs = self._store.get_role_trust_policies()
            principal_arns = list(self._store.iter_principal_arns())
            arn_to_int = {arn: i for i, arn in enumerate(principal_arns)}

            from pyroaring import BitMap
            by_account: dict[str, BitMap] = {}
            for arn, idx in arn_to_int.items():
                acct = arn.split(":")[4] if arn.count(":") >= 4 else ""
                by_account.setdefault(acct, BitMap()).add(idx)
            universal_bm = BitMap(range(len(principal_arns)))

            # Publish: all the "supporting" state must be visible before the
            # readiness signal so the outer fast-path check is sound.
            self._principal_arn_to_int = arn_to_int
            self._int_to_principal_arn = principal_arns
            self._principals_by_account_bm = by_account
            self._universal_principal_bm = universal_bm
            self._trust_docs_cache = docs   # ← readiness signal, set last

    def _resolve_principal_entry_to_bm(self, entry: str) -> BitMap:
        """Resolve a single Principal.AWS string entry to a BitMap of
        principal_ids. Handles every shape AWS accepts:

        - ``"*"`` → universal bitmap (all principals)
        - bare 12-digit account → normalised to ``arn:aws:iam::<id>:root``
        - account root ARN → bitmap of all principals in that account
        - ARN with wildcards (``*`` or ``?``) → regex-match against universe
        - exact ARN → single bit (or empty if not in universe)
        """
        from pyroaring import BitMap
        assert self._universal_principal_bm is not None  # _ensure_trust_state ran
        assert self._principals_by_account_bm is not None
        assert self._principal_arn_to_int is not None

        if entry == "*":
            return self._universal_principal_bm
        # Bare 12-digit account → root
        if entry.isdigit() and len(entry) == 12:
            entry = f"arn:aws:iam::{entry}:root"
        # Account root → all principals in that account
        if entry.endswith(":root"):
            parts = entry.split(":")
            if len(parts) >= 5:
                return self._principals_by_account_bm.get(parts[4], BitMap())
            return BitMap()
        # ARN pattern with wildcards
        if "*" in entry or "?" in entry:
            from awshound.core.evaluation.trust_policy import arn_pattern_to_regex
            regex = arn_pattern_to_regex(entry)
            bm = BitMap()
            for arn, idx in self._principal_arn_to_int.items():
                if regex.match(arn):
                    bm.add(idx)
            return bm
        # Exact ARN
        idx = self._principal_arn_to_int.get(entry)
        return BitMap([idx]) if idx is not None else BitMap()

    def _get_role_trust_bm(self, role_arn: str, action: str = "sts:AssumeRole") -> BitMap:
        """Return a BitMap of principal_ids that *role_arn*'s trust policy
        permits for *action*. Built lazily per (role, action) and cached for
        the lifetime of the evaluator.
        """
        from pyroaring import BitMap
        cache_key = (role_arn, action)
        cached = self._role_trust_bm_cache.get(cache_key)
        if cached is not None:
            return cached

        self._ensure_trust_state()
        assert self._trust_docs_cache is not None

        trust_doc = self._trust_docs_cache.get(role_arn)
        if isinstance(trust_doc, str):
            trust_doc = json.loads(trust_doc)
        bm = BitMap()
        if trust_doc:
            action_lower = action.lower()
            for stmt in trust_doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                stmt_actions = stmt.get("Action", [])
                if isinstance(stmt_actions, str):
                    stmt_actions = [stmt_actions]
                if not any(
                    a.lower() in (action_lower, "sts:*", "*") for a in stmt_actions
                ):
                    continue
                principal_block = stmt.get("Principal", {})
                if principal_block == "*":
                    bm |= self._universal_principal_bm  # type: ignore[operator]
                    continue
                if isinstance(principal_block, str):
                    aws_entries = [principal_block]
                elif isinstance(principal_block, dict):
                    aws = principal_block.get("AWS", [])
                    aws_entries = [aws] if isinstance(aws, str) else list(aws)
                else:
                    continue
                for entry in aws_entries:
                    bm |= self._resolve_principal_entry_to_bm(entry)

        with self._trust_cache_lock:
            self._role_trust_bm_cache.setdefault(cache_key, bm)
        return self._role_trust_bm_cache[cache_key]

    def get_cache_sizes(self) -> dict[str, int]:
        """Return shallow byte sizes of each trust-related cache.

        Companion to ``AccountDataStore.get_cache_sizes()``. Used by the
        per-account flush hook to publish the trust-side memory footprint
        into metrics.json for growth-trajectory diagnosis.
        """
        import sys
        def deep_size(container) -> int:  # type: ignore[no-untyped-def]
            if container is None:
                return 0
            try:
                base = sys.getsizeof(container)
                if isinstance(container, dict):
                    base += sum(sys.getsizeof(v) for v in container.values())
                elif isinstance(container, list):
                    base += sum(sys.getsizeof(v) for v in container)
                return base
            except Exception:
                return 0
        return {
            "trust_docs_cache_bytes":      deep_size(self._trust_docs_cache),
            "role_trust_bm_cache_bytes":   deep_size(self._role_trust_bm_cache),
            "principal_arn_to_int_bytes":  deep_size(self._principal_arn_to_int),
        }

    def principals_with_action_bm(
        self,
        principal_arns,  # type: ignore[no-untyped-def]
        action: str,
    ):  # type: ignore[no-untyped-def]
        """Same predicate as ``principals_with_action`` but returns a BitMap
        of principal int ids (using the trust-state index).

        Used by edge processors that want to intersect this set against a
        role's trust bitmap — the bitmap AND picks out the small set
        satisfying BOTH conditions in microseconds, regardless of which
        side is more selective.
        """
        from pyroaring import BitMap
        self._ensure_trust_state()
        assert self._principal_arn_to_int is not None
        bm = BitMap()
        for arn in principal_arns:
            pid = self._principal_arn_to_int.get(arn)
            if pid is None:
                continue
            try:
                perms = self._get_permissions(arn)
            except (EntityNotFoundException, ValueError, KeyError):
                continue
            if action in perms.allow_by_action or action in perms.deny_by_action:
                bm.add(pid)
        return bm

    def role_trust_bm(
        self, role_arn: str, action: str = "sts:AssumeRole",
    ):  # type: ignore[no-untyped-def]
        """Public accessor for a role's trust-permits bitmap.

        Exposes the lazily-built per-role bitmap so callers can intersect
        it directly against other principal bitmaps (e.g., the set of
        principals with the IAM-side allow). Without this, callers would
        iterate ``trusted_principals_for`` and lose the O(N+M) bitmap-AND
        advantage.
        """
        return self._get_role_trust_bm(role_arn, action)

    def principal_arn_from_int(self, pid: int) -> str | None:
        """Reverse lookup for the trust-state principal int index."""
        self._ensure_trust_state()
        assert self._int_to_principal_arn is not None
        if 0 <= pid < len(self._int_to_principal_arn):
            return self._int_to_principal_arn[pid]
        return None

    def trusted_principals_for(
        self,
        role_arn: str,
        action: str = "sts:AssumeRole",
    ) -> Iterator[str]:
        """Yield each principal ARN whose trust the role permits for *action*.

        Reverses the iteration vs ``trust_permits``: instead of asking
        "does this role trust this principal?" 50K × 10K times, this enumerates
        only the small set of principals the role actually trusts (typically
        1-10). Drop-in for edge processors that need to check the dual
        (IAM × trust) condition — skip the principal × role nested loop
        entirely.
        """
        self._ensure_trust_state()
        assert self._int_to_principal_arn is not None
        bm = self._get_role_trust_bm(role_arn, action)
        for pid in bm:
            yield self._int_to_principal_arn[pid]

    def trust_permits(
        self,
        role_arn: str,
        principal_arn: str,
        action: str = "sts:AssumeRole",
    ) -> bool:
        """Fast O(1) bitmap check: does *role_arn*'s trust policy permit
        *principal_arn* to perform *action*?

        Use this as a pre-filter before the more expensive
        :meth:`check_trust_policy` call (which also returns conditions).
        Saves the per-(principal × role) DB lookups that previously dominated
        ``CanAssumeRoleEdgeProcessor`` and similar dual-check processors.
        """
        self._ensure_trust_state()
        assert self._principal_arn_to_int is not None
        pid = self._principal_arn_to_int.get(principal_arn)
        if pid is None:
            return False
        return pid in self._get_role_trust_bm(role_arn, action)

    def _get_permissions(self, principal_arn: str):  # type: ignore[no-untyped-def]
        """Get or compute effective permissions for a principal.

        Returns a :class:`CompressedPermissions` (the Statement-bundled form;
        see ``awshound.core.evaluation.compressed_permissions``). The cache stores
        this compact form rather than the raw iam-ape ``PermissionsContainer``.
        """
        return self._store.get_permissions(principal_arn)

    def principals_with_action(
        self, principal_arns: list[str], action: str
    ) -> list[str]:
        """Return the subset of *principal_arns* whose policies reference *action*.

        A principal is included when *action* appears as a key in either
        ``allow_by_action`` or ``deny_by_action`` of its (cached)
        :class:`CompressedPermissions`. This is the cheap pre-filter that
        attack-path edge processors use to skip the (principal × target)
        inner loop for principals whose policies couldn't possibly emit
        an edge for the action.
        """
        out: list[str] = []
        for arn in principal_arns:
            try:
                perms = self._get_permissions(arn)
            except (EntityNotFoundException, ValueError, KeyError):
                continue
            if action in perms.allow_by_action or action in perms.deny_by_action:
                out.append(arn)
        return out

    def evaluate_arn(
        self,
        pattern: str,
        *,
        account_id: str | None = None,
        arn_types: set[str] | None = None,
    ) -> list[str]:
        """Match ARNs against an AWS IAM wildcard pattern.

        Supports AWS IAM wildcard syntax:
        - ``*`` matches zero or more characters
        - ``?`` matches exactly one character

        Args:
            pattern: ARN pattern with wildcards (e.g., ``arn:aws:iam::111111111111:user/admin*``)
            account_id: If provided, only match ARNs from this account
            arn_types: Filter to specific types. Valid values:
                {"user", "group", "role", "policy", "inline_policy",
                 "instance_profile", "saml_provider", "oidc_provider",
                 "root", "aws_managed_policy"}
                If None, matches against all types.

        Returns:
            List of ARNs matching the pattern.

        Raises:
            KeyError: If account_id is provided but not found in the store.
            ValueError: If arn_types contains invalid values.

        Example:
            >>> store = AccountDataStore()
            >>> store.add_from_auth_details(gaad_data)
            >>> evaluator = PolicyEvaluator(store)
            >>> evaluator.evaluate_arn("arn:aws:iam::*:user/admin*")
            ['arn:aws:iam::111111111111:user/admin', 'arn:aws:iam::111111111111:user/admin-backup']
        """
        # Validate arn_types if provided
        if arn_types is not None:
            invalid = arn_types - _VALID_ARN_TYPES
            if invalid:
                raise ValueError(
                    f"Invalid arn_types: {sorted(invalid)}. "
                    f"Valid values are: {sorted(_VALID_ARN_TYPES)}"
                )

        # Validate account_id exists (raises KeyError if not found)
        if account_id is not None and account_id not in self._store:
            raise KeyError(f"Account {account_id} not found in store")

        # Collect candidate ARNs by looking each requested type up in the
        # shared type → store-method mapping above.
        types_to_check = arn_types if arn_types is not None else _VALID_ARN_TYPES
        candidates: list[str] = []
        for arn_type in types_to_check:
            method = getattr(self._store, _ARN_TYPE_TO_STORE_METHOD[arn_type])
            candidates.extend(method(account_id))

        regex = arn_pattern_to_regex(pattern)
        return [arn for arn in candidates if regex.match(arn)]

    def can_perform_action(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> PermissionCheckResult:
        """Check if a principal can perform an action on a resource.

        Args:
            principal_arn: ARN of the IAM principal.
            action: IAM action string (e.g. ``iam:AttachUserPolicy``).
            resource_arn: ARN of the target resource.

        Returns:
            PermissionCheckResult with allow/deny status and conditions.
        """
        try:
            permissions = self._get_permissions(principal_arn)
        except (EntityNotFoundException, ValueError):
            return PermissionCheckResult(allowed=False)

        variable_context: PolicyVariableContext | None = None

        def match_pattern(pattern: str, source: str) -> bool:
            """Substitute policy vars (if present + source supports them),
            then regex-match the result against *resource_arn*."""
            nonlocal variable_context
            if has_policy_variables(pattern) and self._store.policy_source_supports_variables(
                principal_arn, source,
            ):
                if variable_context is None:
                    variable_context = self._store.get_policy_variable_context(
                        principal_arn, action, resource_arn,
                    )
                pattern = resolve_policy_variables(
                    pattern, variable_context, variables_enabled=True,
                )
            return resource_matches(pattern, resource_arn)

        # Resolve the target ARN to its int id once; bitmaps store int ids,
        # so membership checks need this. ``None`` means the target isn't in
        # the store's universe — fast path can't fire, fall back to regex.
        target_idx = self._store.arn_to_int(resource_arn)

        def stmt_matches(stmt) -> bool:  # type: ignore[no-untyped-def]
            """Check whether *resource_arn* falls under *stmt*'s resource side.

            The pre-resolved BitMap (``matched_arns``) is a fast-path
            optimisation when ``resource_arn`` was known at compress time.
            Two cases miss the fast path:
              - ``resource_arn`` is itself a wildcard pattern (e.g. some edge
                processors pass ``arn:...:*/role/*`` as the query target).
              - ``resource_arn`` is a cross-account / synthetic ARN that
                wasn't in the universe when compress ran.
            For both, fall through to a regex match against the original
            pattern (always kept as ``fallback_*``).
            """
            # A statement can carry BOTH a positive Resource and a NotResource
            # — e.g. an identity grant on ``bucket/*`` clipped by a ceiling whose
            # NotResource carves out ``bucket/secret/*``. The target matches only
            # if it is on the positive side AND not on the excluded side.
            has_positive = stmt.matched_arns is not None or stmt.fallback_resource is not None
            if not stmt.is_universal and has_positive:
                positive = (
                    stmt.matched_arns is not None
                    and target_idx is not None
                    and target_idx in stmt.matched_arns
                ) or (
                    stmt.fallback_resource is not None
                    and match_pattern(stmt.fallback_resource, stmt.source)
                )
                if not positive:
                    return False
            elif not stmt.is_universal and not has_positive:
                # No positive resource constraint: valid only as a pure
                # NotResource statement; otherwise nothing matches.
                if stmt.excluded_arns is None and stmt.fallback_not_resource is None:
                    return False
            # NotResource (exclusion) side applies on top of any positive match.
            if stmt.excluded_arns is not None or stmt.fallback_not_resource is not None:
                excluded = (
                    stmt.excluded_arns is not None
                    and target_idx is not None
                    and target_idx in stmt.excluded_arns
                ) or (
                    stmt.fallback_not_resource is not None
                    and match_pattern(stmt.fallback_not_resource, stmt.source)
                )
                if excluded:
                    return False
            return True

        # Collect matched statements; defer the allow/deny decision to
        # the shared condition-aware resolver so the tri-state bias rule
        # cannot drift across evaluators (Convention #12).
        #
        # ``CompressedPermissions.Statement`` already exposes the
        # ``.condition`` and ``.source`` attributes the resolver reads,
        # so we pass Statement instances directly rather than allocating
        # a MatchedStatement wrapper per matched statement. That wrapper
        # cost dominated allocations on broad-allow principals.
        matched_allows = [
            stmt for stmt in permissions.allow_by_action.get(action, ())
            if stmt_matches(stmt)
        ]
        matched_denies = [
            stmt for stmt in permissions.deny_by_action.get(action, ())
            if stmt_matches(stmt)
        ]

        if not matched_allows and not matched_denies:
            outcome, blocking = self._classify_deny(permissions, action, stmt_matches)
            return PermissionCheckResult(
                allowed=False, outcome=outcome, blocking_source=blocking
            )

        # The resolver lazily invokes the factory only when a matched
        # statement has a non-None condition; the unconditional path
        # avoids the two-DB-lookup cost of get_policy_variable_context.
        def _ctx_factory() -> PolicyVariableContext:
            nonlocal variable_context
            if variable_context is None:
                variable_context = self._store.get_policy_variable_context(
                    principal_arn, action, resource_arn,
                )
            return variable_context

        resolution = resolve_matched_statements(
            matched_allows, matched_denies, _ctx_factory,
        )
        if resolution.allowed:
            outcome = PermissionOutcome.ALLOWED
            blocking = None
        elif resolution.denied:
            outcome = PermissionOutcome.EXPLICIT_DENY
            blocking = resolution.deny_sources[0] if resolution.deny_sources else None
        else:
            # Matched allows existed but were all discarded (e.g. conditions
            # resolved false); no grant effectively applies -> implicit deny.
            outcome = PermissionOutcome.IMPLICIT_DENY
            blocking = None
        return PermissionCheckResult(
            allowed=resolution.allowed,
            denied=resolution.denied,
            conditions=resolution.conditions,
            allow_sources=resolution.allow_sources,
            deny_sources=resolution.deny_sources,
            outcome=outcome,
            blocking_source=blocking,
        )

    @staticmethod
    def _classify_deny(permissions, action, stmt_matches):  # type: ignore[no-untyped-def]
        """Attribute a no-matching-statement denial to a cause.

        Implicit deny unless the identity *did* grant this (action, resource)
        pre-ceiling — in which case a guardrail clipped it. Boundary, then SCP,
        then RCP are checked in turn; the first applied guardrail whose own
        permitted set doesn't cover it is the cause. Only runs on the deny path,
        so the hot allow path pays nothing.
        """
        def covers(index) -> bool:  # type: ignore[no-untyped-def]
            return any(stmt_matches(s) for s in index.get(action, ()))

        def first_source(index) -> str | None:  # type: ignore[no-untyped-def]
            for stmts in index.values():
                for stmt in stmts:
                    return stmt.source
            return None

        if not covers(permissions.identity_allow_by_action):
            return PermissionOutcome.IMPLICIT_DENY, None
        if permissions.has_boundary and not covers(permissions.boundary_allow_by_action):
            return PermissionOutcome.DENIED_BY_BOUNDARY, first_source(
                permissions.boundary_allow_by_action
            )
        if permissions.has_scp and not covers(permissions.scp_allow_by_action):
            return PermissionOutcome.DENIED_BY_SCP, first_source(permissions.scp_allow_by_action)
        # RCP is an org guardrail too; reported under DENIED_BY_SCP (the enum's
        # org-guardrail bucket) with the RCP as the blocking source.
        if permissions.has_rcp and not covers(permissions.rcp_allow_by_action):
            return PermissionOutcome.DENIED_BY_SCP, first_source(permissions.rcp_allow_by_action)
        return PermissionOutcome.IMPLICIT_DENY, None

    def principal_can_perform(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> bool:
        """Check whether a principal is allowed to perform an action on a resource.

        Args:
            principal_arn: ARN of the IAM principal.
            action: IAM action string (e.g. ``iam:AttachUserPolicy``).
            resource_arn: ARN of the target resource.

        Returns:
            ``True`` if the action is effectively allowed.
        """
        return self.can_perform_action(principal_arn, action, resource_arn).allowed

    def get_all_principal_arns(self, account_id: str | None = None) -> list[str]:
        """Return all principal ARNs (users and roles) in the store.

        Args:
            account_id: If provided, only return principals from this account.
                If None, return principals from all accounts.

        Returns:
            List of principal ARN strings.
        """
        principals: list[str] = []
        principals.extend(self._store.get_user_arns(account_id))
        principals.extend(self._store.get_role_arns(account_id))
        return principals

    def extract_trusted_principals(self, principal: object) -> list[str]:
        """Extract AWS and Service principals from a trust policy Principal block.

        Handles all principal formats:
        - ``"*"`` wildcard
        - Bare string principal
        - ``Principal.AWS`` entries (bare 12-digit account IDs are normalized
          to ``arn:aws:iam::{id}:root``)
        - ``Principal.Service`` entries

        Federated principals are skipped (handled separately by
        TRUSTS_SAML/OIDC_PROVIDER edges).

        Args:
            principal: The Principal field from a trust policy statement.

        Returns:
            List of principal ARN strings (or service identifiers).
        """
        principals: list[str] = []

        if principal == "*":
            return ["*"]

        if isinstance(principal, str):
            return [principal]

        if not isinstance(principal, dict):
            return principals

        aws_principals = principal.get("AWS", [])
        if isinstance(aws_principals, str):
            aws_principals = [aws_principals]
        for p in aws_principals:
            if p.isdigit() and len(p) == 12:
                principals.append(f"arn:aws:iam::{p}:root")
            else:
                principals.append(p)

        service_principals = principal.get("Service", [])
        if isinstance(service_principals, str):
            service_principals = [service_principals]
        principals.extend(service_principals)

        return principals

    def _check_trust_policy_impl(
        self,
        role_arn: str,
        target_arn: str,
        action: str,
        match_fn: _TrustMatchFn,
    ) -> TrustCheckResult:
        """Shared implementation for trust policy checking.

        Both ``check_trust_policy`` and ``check_federated_trust_policy``
        follow the same structure -- the only difference is the matching
        function applied to the Principal block.

        Args:
            role_arn: ARN of the target role.
            target_arn: ARN to match (principal or federated provider).
            action: The STS action to check.
            match_fn: Callable ``(principal_block, target_arn) -> bool``.

        Returns:
            TrustCheckResult indicating whether the target is trusted
            and any conditions attached to the trust.
        """
        # Use the evaluator-level trust-doc cache rather than per-call DB
        # fetch — kills the original N-fetches-per-account hot spot.
        self._ensure_trust_state()
        assert self._trust_docs_cache is not None
        trust_policy_doc = self._trust_docs_cache.get(role_arn)

        # The resolver lazily invokes the factory only when a matched
        # trust statement has a non-None condition — most trust
        # statements are unconditional principal matches and don't pay
        # the two-DB-lookup cost.
        def _ctx_factory() -> PolicyVariableContext:
            return self._store.get_policy_variable_context(
                principal_arn=target_arn,
                action=action,
                resource_arn=role_arn,
            )
        return _evaluate_trust_doc(
            trust_policy_doc, target_arn, action, match_fn,
            context_factory=_ctx_factory,
        )

    def check_trust_policy(
        self,
        role_arn: str,
        principal_arn: str,
        action: str = "sts:AssumeRole",
    ) -> TrustCheckResult:
        """Check if a role's trust policy allows a principal to assume it.

        Retrieves the trust policy for the given role and evaluates whether
        the principal is trusted for the specified action.

        Args:
            role_arn: ARN of the target role.
            principal_arn: ARN of the principal attempting to assume the role.
            action: The STS action to check (default ``sts:AssumeRole``).
                Pass ``sts:AssumeRoleWithSAML`` or ``sts:AssumeRoleWithWebIdentity``
                for other federation edge types.

        Returns:
            TrustCheckResult indicating whether the principal is trusted
            and any conditions attached to the trust.
        """
        return self._check_trust_policy_impl(
            role_arn, principal_arn, action, trust_principal_matches,
        )

    def check_federated_trust_policy(
        self,
        role_arn: str,
        provider_arn: str,
        action: str,
    ) -> TrustCheckResult:
        """Check if a role's trust policy allows a federated provider to assume it.

        Same structure as ``check_trust_policy()`` but matches
        ``Principal.Federated`` entries instead of ``Principal.AWS``.

        Args:
            role_arn: ARN of the target role.
            provider_arn: ARN of the federation provider (SAML or OIDC).
            action: The STS action to check (e.g. ``sts:AssumeRoleWithSAML``).

        Returns:
            TrustCheckResult indicating whether the provider is trusted
            and any conditions attached to the trust.
        """
        return self._check_trust_policy_impl(
            role_arn, provider_arn, action, trust_federated_matches,
        )
