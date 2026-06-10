"""AWS Organizations queries for AccountDataStore.

Organizations data is unique in two ways: the full payload (account list,
SCP/RCP policies, OU tree) is kept *on the store instance* as
``store._organization_data``, and per-account SCP/RCP membership is
denormalised into ``store._scp_policies_by_account`` /
``store._rcp_policies_by_account`` so the policy evaluator can look it
up without a join. These helpers preserve that contract; they don't
touch the SCP-expansion cache (that lives with the permissions logic).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from awshound.core.models.types import OrganizationsData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_organization_data(store: AccountDataStore, org_data: OrganizationsData) -> None:
    """Store Organizations data and rebuild per-account SCP/RCP mappings.

    Also invalidates the permissions cache because SCPs are part of every
    principal's effective-policy evaluation; stale cached permissions
    would silently reflect the old SCP set.
    """
    store._organization_data = org_data
    with store._db_lock:
        store._store.ingest_organizations(org_data)

    store._scp_policies_by_account.clear()
    for policy in org_data.get("SCPPolicies", []):
        for account_id in policy.get("AccountIds", []):
            store._scp_policies_by_account.setdefault(account_id, []).append(policy)

    store._rcp_policies_by_account.clear()
    for policy in org_data.get("RCPPolicies", []):
        for account_id in policy.get("AccountIds", []):
            store._rcp_policies_by_account.setdefault(account_id, []).append(policy)

    store.clear_permissions_cache()


def get_organization_data(store: AccountDataStore) -> OrganizationsData | None:
    """Return the cached Organizations payload, or ``None`` if never ingested."""
    return store._organization_data


def get_scp_policies(
    store: AccountDataStore, account_id: str | None = None
) -> list[dict[str, Any]]:
    """Return SCP policies — all of them, or those attached to one account."""
    if account_id is not None:
        return list(store._scp_policies_by_account.get(account_id, []))
    if store._organization_data is None:
        return []
    return list(store._organization_data.get("SCPPolicies", []))


def get_rcp_policies(
    store: AccountDataStore, account_id: str | None = None
) -> list[dict[str, Any]]:
    """Return RCP policies — all of them, or those attached to one account."""
    if account_id is not None:
        return list(store._rcp_policies_by_account.get(account_id, []))
    if store._organization_data is None:
        return []
    return list(store._organization_data.get("RCPPolicies", []))


def get_scp_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return ARNs of SCP policies (all or per-account)."""
    return [p["Arn"] for p in get_scp_policies(store, account_id) if "Arn" in p]


def get_rcp_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return ARNs of RCP policies (all or per-account)."""
    return [p["Arn"] for p in get_rcp_policies(store, account_id) if "Arn" in p]


def organization_path_for_account(
    store: AccountDataStore, account_id: str | None
) -> str | None:
    """Return the AWS PrincipalOrgPaths-style path for a known member account.

    Format: ``o-org/r-root/ou-.../`` with a trailing slash. Returns
    ``None`` when org data is not ingested or the account is not a
    member.
    """
    if not account_id or store._organization_data is None:
        return None
    paths = cast(
        dict[str, str], store._organization_data.get("AccountOrgPaths", {}),
    )
    value = paths.get(account_id)
    return str(value) if value else None


def organization_id_for_account(
    store: AccountDataStore, account_id: str | None
) -> str | None:
    """Return the loaded Organizations ID iff ``account_id`` is a known member.

    Membership is satisfied by either a store-known account or appearance
    in any SCP/RCP ``AccountIds`` list.
    """
    if not account_id or store._organization_data is None:
        return None
    org_id = store._organization_data.get("Organization", {}).get("Id")
    if not org_id:
        return None
    if store._account_exists(account_id):
        return str(org_id)
    for policy_key in ("SCPPolicies", "RCPPolicies"):
        policies = cast(list[dict[str, Any]], store._organization_data.get(policy_key, []))
        for policy in policies:
            if account_id in policy.get("AccountIds", []):
                return str(org_id)
    return None
