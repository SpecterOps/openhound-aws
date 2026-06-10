"""IAM read queries for AccountDataStore.

IAM is the densest service the store owns: principals, policies (customer-
and AWS-managed), inline policies, instance profiles, and role trust
policies all live here. This module groups the SQL reads in one place
and leaves the cache + reconstruction + write-side logic on
:class:`AccountDataStore` itself.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


# ---------------------------------------------------------------------------
# Principal ARN queries (user / group / role)
# ---------------------------------------------------------------------------


def entity_arns(
    store: AccountDataStore, entity_type: str, account_id: str | None
) -> list[str]:
    """Return ARNs for ``principal`` rows of *entity_type*, optionally scoped."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            "SELECT arn FROM principal WHERE entity_type = ? AND account_id = ?",
            [entity_type, account_id],
        )
    else:
        rows = store._fetchall(
            "SELECT arn FROM principal WHERE entity_type = ?",
            [entity_type],
        )
    return [r[0] for r in rows]


def iter_entity_arns(
    store: AccountDataStore, entity_type: str, account_id: str | None
) -> Iterator[str]:
    """Stream ARNs for ``principal`` rows of *entity_type*, optionally scoped."""
    if account_id is not None:
        store._require_account(account_id)
        sql = "SELECT arn FROM principal WHERE entity_type = ? AND account_id = ?"
        params: list[Any] = [entity_type, account_id]
    else:
        sql = "SELECT arn FROM principal WHERE entity_type = ?"
        params = [entity_type]
    for (arn,) in store._stream(sql, params):
        yield arn


def get_root_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return account-root ARNs (``arn:aws:iam::<id>:root``) for known accounts."""
    if account_id is not None:
        store._require_account(account_id)
        return [f"arn:aws:iam::{account_id}:root"]
    return [f"arn:aws:iam::{aid}:root" for aid in store.account_ids]


# ---------------------------------------------------------------------------
# Role trust policies
# ---------------------------------------------------------------------------


def get_role_trust_policies(
    store: AccountDataStore,
    account_id: str | None = None,
    role_arn: str | None = None,
) -> dict[str, dict]:
    """Return ``{role_arn: trust_policy_document}`` for roles in scope.

    Empty documents are surfaced as ``{}`` so callers can distinguish
    "no trust policy row" (role missing) from "trust policy is empty"
    (role present but blob unset).
    """
    if role_arn is not None:
        if account_id is not None:
            store._require_account(account_id)
            rows = store._fetchall(
                """
                SELECT rt.role_arn, rt.blob
                FROM role_trust rt
                JOIN principal p ON p.arn = rt.role_arn
                WHERE rt.role_arn = ? AND p.account_id = ?
                """,
                [role_arn, account_id],
            )
        else:
            rows = store._fetchall(
                "SELECT role_arn, blob FROM role_trust WHERE role_arn = ?",
                [role_arn],
            )
        if not rows:
            # No trust row — surface ``{role_arn: {}}`` iff the role itself
            # is present in ``principal``; otherwise an empty result.
            if account_id is not None:
                fallback = store._fetchall(
                    "SELECT arn FROM principal WHERE arn = ? AND account_id = ? AND entity_type='role'",
                    [role_arn, account_id],
                )
            else:
                fallback = store._fetchall(
                    "SELECT arn FROM principal WHERE arn = ? AND entity_type='role'",
                    [role_arn],
                )
            return {role_arn: {}} if fallback else {}
        arn, blob = rows[0]
        decoded = store._loads(blob)
        return {arn: decoded if decoded is not None else {}}

    # Bulk: all roles, optionally filtered by account.
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            """
            SELECT p.arn, rt.blob
            FROM principal p
            LEFT JOIN role_trust rt ON rt.role_arn = p.arn
            WHERE p.entity_type = 'role' AND p.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            """
            SELECT p.arn, rt.blob
            FROM principal p
            LEFT JOIN role_trust rt ON rt.role_arn = p.arn
            WHERE p.entity_type = 'role'
            """,
        )
    out: dict[str, dict] = {}
    for arn, blob in rows:
        decoded = store._loads(blob)
        out[arn] = decoded if decoded is not None else {}
    return out


def iter_role_trust_blobs(
    store: AccountDataStore, account_id: str | None
) -> Iterator[dict[str, Any]]:
    """Yield decoded trust-policy documents for roles in scope."""
    if account_id is not None:
        store._require_account(account_id)
        sql = """
            SELECT rt.blob
            FROM role_trust rt
            JOIN principal p ON p.arn = rt.role_arn
            WHERE p.account_id = ?
        """
        params: list[Any] = [account_id]
    else:
        sql = "SELECT blob FROM role_trust"
        params = []
    for (blob,) in store._stream(sql, params):
        decoded = store._loads(blob)
        if isinstance(decoded, dict):
            yield decoded


# ---------------------------------------------------------------------------
# Policy queries (managed, custom, inline)
# ---------------------------------------------------------------------------


def get_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return managed-policy ARNs visible to ``account_id`` (or every account).

    Per-account scoping returns customer-managed policies for the account
    plus the AWS-managed policies attached to any of its principals.
    """
    if account_id is not None:
        store._require_account(account_id)
        customer = [
            r[0]
            for r in store._fetchall(
                "SELECT arn FROM policy WHERE account_id = ?",
                [account_id],
            )
        ]
        aws_managed = [
            r[0]
            for r in store._fetchall(
                """
                SELECT DISTINCT pmp.policy_arn
                FROM principal_managed_policy pmp
                JOIN principal p ON p.arn = pmp.principal_arn
                LEFT JOIN policy po ON po.arn = pmp.policy_arn
                WHERE p.account_id = ? AND po.is_aws_managed = TRUE
                """,
                [account_id],
            )
        ]
        return customer + aws_managed
    rows = store._fetchall("SELECT arn FROM policy")
    return [r[0] for r in rows]


def iter_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream managed-policy ARNs."""
    if account_id is not None:
        for arn in get_policy_arns(store, account_id):
            yield arn
        return
    for (arn,) in store._stream("SELECT arn FROM policy"):
        yield arn


def get_custom_managed_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return customer-managed IAM policy ARNs (excludes AWS-managed)."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            "SELECT arn FROM policy WHERE account_id = ? AND is_aws_managed = FALSE",
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT arn FROM policy WHERE is_aws_managed = FALSE")
    return [r[0] for r in rows]


def get_aws_managed_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return AWS-managed policy ARNs referenced by attached principals."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            """
            SELECT DISTINCT pmp.policy_arn
            FROM principal_managed_policy pmp
            JOIN principal p ON p.arn = pmp.principal_arn
            WHERE p.account_id = ?
              AND (
                pmp.policy_arn LIKE 'arn:aws:iam::aws:%'
                OR pmp.policy_arn LIKE 'arn:aws-cn:iam::aws:%'
                OR pmp.policy_arn LIKE 'arn:aws-us-gov:iam::aws:%'
              )
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            """
            SELECT DISTINCT policy_arn
            FROM principal_managed_policy
            WHERE policy_arn LIKE 'arn:aws:iam::aws:%'
               OR policy_arn LIKE 'arn:aws-cn:iam::aws:%'
               OR policy_arn LIKE 'arn:aws-us-gov:iam::aws:%'
            """,
        )
    return sorted(r[0] for r in rows)


def get_inline_policy_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return synthesised inline-policy IDs (``{principal_arn}/inline-policy/{name}``)."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            """
            SELECT ip.principal_arn, ip.name
            FROM inline_policy ip
            JOIN principal p ON p.arn = ip.principal_arn
            WHERE p.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT principal_arn, name FROM inline_policy")
    return [f"{principal_arn}/inline-policy/{name}" for principal_arn, name in rows]


def get_policy_metadata(
    store: AccountDataStore, policy_arn: str
) -> dict[str, Any] | None:
    """Return collected metadata for a managed policy ARN, or ``None``."""
    row = store._fetchone("SELECT blob FROM policy WHERE arn = ?", [policy_arn])
    if row is None:
        return None
    decoded = store._loads(row[0])
    return decoded if isinstance(decoded, dict) else None


def get_default_policy_document(
    policy: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Return the default policy version's document from a stored policy blob."""
    if policy is None:
        return None
    for version in policy.get("PolicyVersionList") or []:
        if version.get("IsDefaultVersion"):
            doc = version.get("Document")
            return doc if isinstance(doc, dict) else None
    return None


# ---------------------------------------------------------------------------
# Instance profiles
# ---------------------------------------------------------------------------


def get_instance_profile_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return IAM instance profile ARNs (optionally scoped to one account)."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            "SELECT arn FROM instance_profile WHERE account_id = ?",
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT arn FROM instance_profile")
    return [r[0] for r in rows]


def get_instance_profile_to_role_mapping(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, str]:
    """Return ``{instance_profile_arn: role_arn}`` for every profile with a role."""
    if account_id is not None:
        store._require_account(account_id)
        rows = store._fetchall(
            "SELECT arn, role_arn FROM instance_profile WHERE account_id = ? AND role_arn IS NOT NULL",
            [account_id],
        )
    else:
        rows = store._fetchall(
            "SELECT arn, role_arn FROM instance_profile WHERE role_arn IS NOT NULL",
        )
    return dict(rows)


# ---------------------------------------------------------------------------
# Principal metadata
# ---------------------------------------------------------------------------


def get_principal_metadata(
    store: AccountDataStore, principal_arn: str
) -> dict[str, Any] | None:
    """Return the collected IAM metadata blob for ``principal_arn``."""
    row = store._fetchone(
        "SELECT blob FROM principal WHERE arn = ?",
        [principal_arn],
    )
    if row is None:
        return None
    decoded = store._loads(row[0])
    return decoded if isinstance(decoded, dict) else None


def get_group_object(
    auth_details: dict[str, Any], group_name: str
) -> dict[str, Any] | None:
    """Return the ``GroupDetailList`` entry whose ``GroupName`` matches."""
    for group in auth_details.get("GroupDetailList") or []:
        if group.get("GroupName") == group_name:
            return group
    return None
