"""SAML / OIDC federation-provider queries for AccountDataStore.

These ARNs aren't stored in their own table — they're discovered by
scanning role trust policies for ``Principal.Federated`` entries. The
work happens through ``store._iter_role_trust_blobs`` (IAM-flavoured)
plus a tiny shape filter on the substring of the resulting ARN.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def collect_federated_arns_for(
    store: AccountDataStore, account_id: str | None
) -> set[str]:
    """Return every unique ``Principal.Federated`` ARN in role trust policies."""
    out: set[str] = set()
    for doc in store._iter_role_trust_blobs(account_id):
        for stmt in doc.get("Statement", []):
            principal = stmt.get("Principal", {})
            if not isinstance(principal, dict):
                continue
            federated = principal.get("Federated")
            if isinstance(federated, str):
                out.add(federated)
            elif isinstance(federated, list):
                out.update(federated)
    return out


def get_saml_provider_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return SAML provider ARNs (sorted, deduplicated) seen in role trust policies."""
    return sorted(
        arn for arn in collect_federated_arns_for(store, account_id)
        if ":saml-provider/" in arn
    )


def get_oidc_provider_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return OIDC provider ARNs (sorted, deduplicated) seen in role trust policies."""
    return sorted(
        arn for arn in collect_federated_arns_for(store, account_id)
        if ":oidc-provider/" in arn
    )
