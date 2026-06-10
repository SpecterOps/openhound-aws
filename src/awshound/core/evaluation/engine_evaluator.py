"""An evaluator backed by the in-house IAM policy engine.

This is the parity-time seam: it reuses ``PolicyEvaluator``'s query logic
(``can_perform_action`` etc.) but computes each principal's permissions with the
new engine instead of iam-ape. Production still uses the iam-ape path until the
cutover (Issue 9); this exists so the parity harness can exercise the engine
end-to-end through AWSHound's real query layer.

Policy collection (which inline list, group membership, managed default version)
lives here on the AWSHound side — the engine stays GAAD-agnostic.
"""

from __future__ import annotations

import json
from typing import Any

from awshound.core.evaluation.compressed_permissions import (
    CompressedPermissions,
    compress_effective,
)
from awshound.core.evaluation.iam_policy.catalog import ActionCatalog
from awshound.core.evaluation.iam_policy.engine import IamPolicyEngine
from awshound.core.evaluation.iam_policy.model import CompiledPolicy
from awshound.core.evaluation.policy_evaluator import PolicyEvaluator
from awshound.core.models.account_data import AccountDataStore

_INLINE_KEYS = ("UserPolicyList", "RolePolicyList", "GroupPolicyList")


def default_policy_document(policy_blob: dict[str, Any]) -> dict[str, Any] | None:
    """The default-version document of a managed-policy GAAD blob."""
    for version in policy_blob.get("PolicyVersionList", []):
        if version.get("IsDefaultVersion"):
            document = version.get("Document")
            return document if isinstance(document, dict) else None
    return None


def collect_identity_documents(
    store: AccountDataStore, principal_arn: str
) -> list[tuple[str, dict[str, Any]]]:
    """Collect ``(source, document)`` for every identity policy that applies to a
    principal: its inline + attached managed policies, plus — for users — those of
    every group it belongs to.
    """
    parts = principal_arn.split(":")
    if len(parts) < 5 or not parts[4]:
        raise ValueError(f"Cannot determine account from ARN: {principal_arn}")
    bundle = store._get_account_bundle(parts[4])

    entry = bundle.principals.get(principal_arn)
    if entry is None:
        raise ValueError(f"Principal not found: {principal_arn}")
    entity_type, principal_blob = entry

    owners: list[tuple[str, dict[str, Any]]] = [(principal_arn, principal_blob)]
    if entity_type == "user":
        for group_arn in bundle.groups_by_user.get(principal_arn, ()):
            group_entry = bundle.principals.get(group_arn)
            if group_entry is not None:
                owners.append((group_arn, group_entry[1]))

    documents: list[tuple[str, dict[str, Any]]] = []
    for owner_arn, blob in owners:
        # Inline policies are embedded in the principal/group blob.
        for key in _INLINE_KEYS:
            for inline in blob.get(key, []):
                document = inline.get("PolicyDocument")
                if isinstance(document, dict):
                    documents.append((f"{owner_arn}/{inline.get('PolicyName', '')}", document))
        # Attached managed policies resolve to their default version.
        for policy_arn in bundle.managed_by_principal.get(owner_arn, ()):
            blob_policy = bundle.policy_blobs.get(policy_arn)
            if isinstance(blob_policy, dict):
                document = default_policy_document(blob_policy)
                if document is not None:
                    documents.append((policy_arn, document))
    return documents


def collect_boundary_documents(
    store: AccountDataStore, principal_arn: str
) -> list[tuple[str, dict[str, Any]]]:
    """Collect the principal's permission-boundary policy document, if any."""
    parts = principal_arn.split(":")
    if len(parts) < 5 or not parts[4]:
        return []
    bundle = store._get_account_bundle(parts[4])
    boundary_arn = bundle.boundary_by_principal.get(principal_arn, "")
    if not boundary_arn:
        return []
    blob = bundle.policy_blobs.get(boundary_arn)
    if not isinstance(blob, dict):
        return []
    document = default_policy_document(blob)
    return [(boundary_arn, document)] if document is not None else []


class EngineBackedEvaluator(PolicyEvaluator):
    """``PolicyEvaluator`` whose per-principal permissions come from the engine."""

    def __init__(self, store: AccountDataStore, engine: IamPolicyEngine | None = None) -> None:
        super().__init__(store)
        self._engine = engine or IamPolicyEngine(ActionCatalog.load_bundled())
        self._perm_cache: dict[str, CompressedPermissions] = {}
        # SCPs are account-wide: compile once per account, reuse across principals.
        self._scp_cache: dict[str, list[CompiledPolicy]] = {}
        # A managed policy attached to many principals compiles once.
        self._compile_cache: dict[tuple[str, str], CompiledPolicy] = {}

    def _compile_cached(self, doc: dict[str, Any], source: str) -> CompiledPolicy:
        key = (source, json.dumps(self._engine.normalize(doc), sort_keys=True))
        cached = self._compile_cache.get(key)
        if cached is None:
            cached = self._engine.compile(doc, source=source)
            self._compile_cache[key] = cached
        return cached

    def _scp_for_account(self, account_id: str) -> list[CompiledPolicy]:
        cached = self._scp_cache.get(account_id)
        if cached is None:
            cached = [
                self._compile_cached(json.loads(scp["Content"]), scp["Arn"])
                for scp in self._store._scp_policies_by_account.get(account_id, [])
            ]
            self._scp_cache[account_id] = cached
        return cached

    def _get_permissions(self, principal_arn: str) -> CompressedPermissions:  # type: ignore[override]
        cached = self._perm_cache.get(principal_arn)
        if cached is None:
            cached = self._build_permissions(principal_arn)
            self._perm_cache[principal_arn] = cached
        return cached

    def _build_permissions(self, principal_arn: str) -> CompressedPermissions:
        documents = collect_identity_documents(self._store, principal_arn)
        compiled = [self._compile_cached(doc, source) for source, doc in documents]
        boundary_docs = collect_boundary_documents(self._store, principal_arn)
        boundary = [self._compile_cached(doc, source) for source, doc in boundary_docs]
        scp = self._scp_for_account(principal_arn.split(":")[4])
        effective = self._engine.combine(
            identity=compiled, boundary=boundary or None, scp=scp or None
        )
        return compress_effective(
            effective, universe=self._store.get_arn_universe(), store=self._store
        )
