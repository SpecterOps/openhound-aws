"""EKS cluster, node-group, access-entry and pod-identity queries.

EKS is the chattiest of the non-IAM services: its data fans out across
``eks_cluster``, ``eks_node_group``, ``eks_access_entry``, and
``eks_pod_identity_association``, plus orphan node groups (cluster_arn
NULL but the ARN's account segment still pins them to an account).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from awshound.core.models.types import EKSData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def _orphan_node_group_filter(account_id: str) -> tuple[str, str]:
    """Return the ``(arn LIKE pattern, sub-clause)`` for orphan node groups.

    Some node groups arrive with ``cluster_arn`` NULL (the GAAD lacked the
    cluster entry). We still want to scope them to an account by matching
    the account segment of the node-group ARN.
    """
    arn_like = f"arn:%:eks:%:{account_id}:%"
    return arn_like, "(cluster_arn IS NULL AND arn LIKE ?)"


def add_eks_data(store: AccountDataStore, eks_data: EKSData) -> None:
    """Replace stored EKS rows for the account in ``eks_data['AccountId']``."""
    account_id = eks_data.get("AccountId", "")
    if not account_id:
        raise ValueError("EKS data missing required 'AccountId' field")
    with store._db_lock:
        store._con.execute(
            """
            DELETE FROM eks_access_entry WHERE cluster_arn IN
              (SELECT arn FROM eks_cluster WHERE account_id = ?)
            """,
            [account_id],
        )
        store._con.execute(
            """
            DELETE FROM eks_pod_identity_association WHERE cluster_arn IN
              (SELECT arn FROM eks_cluster WHERE account_id = ?)
            """,
            [account_id],
        )
        store._con.execute(
            """
            DELETE FROM eks_node_group WHERE cluster_arn IN
              (SELECT arn FROM eks_cluster WHERE account_id = ?)
               OR cluster_arn IS NULL
            """,
            [account_id],
        )
        store._con.execute("DELETE FROM eks_cluster WHERE account_id = ?", [account_id])
        store._store.ingest_eks(eks_data)


def get_eks_data(store: AccountDataStore, account_id: str) -> EKSData | None:
    """Return EKSData for ``account_id``, or ``None`` if never ingested."""
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'eks' LIMIT 1",
        [account_id],
    )
    cluster_rows = store._fetchall(
        "SELECT blob FROM eks_cluster WHERE account_id = ?",
        [account_id],
    )
    arn_like, orphan_clause = _orphan_node_group_filter(account_id)
    ng_rows = store._fetchall(
        f"""
        SELECT blob FROM eks_node_group
        WHERE (
            cluster_arn IN (SELECT arn FROM eks_cluster WHERE account_id = ?)
            OR {orphan_clause}
        )
        """,
        [account_id, arn_like],
    )
    access_rows = store._fetchall(
        """
        SELECT a.blob FROM eks_access_entry a
        JOIN eks_cluster c ON c.arn = a.cluster_arn
        WHERE c.account_id = ?
        """,
        [account_id],
    )
    pi_rows = store._fetchall(
        """
        SELECT pi.blob FROM eks_pod_identity_association pi
        JOIN eks_cluster c ON c.arn = pi.cluster_arn
        WHERE c.account_id = ?
        """,
        [account_id],
    )
    if (
        marker is None
        and not cluster_rows
        and not ng_rows
        and not access_rows
        and not pi_rows
    ):
        return None
    clusters = [obj for obj in (store._loads(b) for (b,) in cluster_rows) if isinstance(obj, dict)]
    node_groups = [obj for obj in (store._loads(b) for (b,) in ng_rows) if isinstance(obj, dict)]
    access_entries = [
        obj for obj in (store._loads(b) for (b,) in access_rows) if isinstance(obj, dict)
    ]
    pod_identities = [
        obj for obj in (store._loads(b) for (b,) in pi_rows) if isinstance(obj, dict)
    ]
    return EKSData(
        AccountId=account_id,
        Clusters=clusters,
        NodeGroups=node_groups,
        AccessEntries=access_entries,
        PodIdentityAssociations=pod_identities,
    )


def get_eks_cluster_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return EKS cluster ARNs (optionally scoped to one account)."""
    if account_id is not None:
        rows = store._fetchall(
            "SELECT arn FROM eks_cluster WHERE account_id = ?",
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT arn FROM eks_cluster")
    return [r[0] for r in rows]


def iter_eks_cluster_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream EKS cluster ARNs (optionally scoped to one account)."""
    if account_id is not None:
        sql = "SELECT arn FROM eks_cluster WHERE account_id = ?"
        params: list[Any] = [account_id]
    else:
        sql = "SELECT arn FROM eks_cluster"
        params = []
    for (arn,) in store._stream(sql, params):
        yield arn


def get_eks_node_group_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return EKS node group ARNs, including orphans for the given account."""
    if account_id is not None:
        arn_like, orphan_clause = _orphan_node_group_filter(account_id)
        rows = store._fetchall(
            f"""
            SELECT arn FROM eks_node_group
            WHERE cluster_arn IN (SELECT arn FROM eks_cluster WHERE account_id = ?)
               OR {orphan_clause}
            """,
            [account_id, arn_like],
        )
    else:
        rows = store._fetchall("SELECT arn FROM eks_node_group")
    return [r[0] for r in rows]


def iter_eks_node_group_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream EKS node group ARNs (including orphans for the given account)."""
    if account_id is not None:
        arn_like, orphan_clause = _orphan_node_group_filter(account_id)
        sql = f"""
            SELECT arn FROM eks_node_group
            WHERE cluster_arn IN (SELECT arn FROM eks_cluster WHERE account_id = ?)
               OR {orphan_clause}
        """
        params: list[Any] = [account_id, arn_like]
    else:
        sql = "SELECT arn FROM eks_node_group"
        params = []
    for (arn,) in store._stream(sql, params):
        yield arn


def get_eks_cluster_oidc_issuers(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, str]:
    """Map cluster ARN → OIDC issuer URL for every cluster that has one."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT arn, oidc_issuer FROM eks_cluster
            WHERE account_id = ? AND oidc_issuer IS NOT NULL AND oidc_issuer != ''
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            """
            SELECT arn, oidc_issuer FROM eks_cluster
            WHERE oidc_issuer IS NOT NULL AND oidc_issuer != ''
            """,
        )
    return dict(rows)


def get_eks_cluster_node_group_map(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, list[str]]:
    """Map cluster ARN → list of node group ARNs."""
    if account_id is not None:
        arn_like = f"arn:%:eks:%:{account_id}:%"
        rows = store._fetchall(
            """
            SELECT cluster_arn, arn FROM eks_node_group
            WHERE cluster_arn IS NOT NULL AND (
                cluster_arn IN (SELECT arn FROM eks_cluster WHERE account_id = ?)
                OR arn LIKE ?
            )
            """,
            [account_id, arn_like],
        )
    else:
        rows = store._fetchall(
            "SELECT cluster_arn, arn FROM eks_node_group WHERE cluster_arn IS NOT NULL",
        )
    out: dict[str, list[str]] = {}
    for cluster_arn, ng_arn in rows:
        out.setdefault(cluster_arn, []).append(ng_arn)
    return out


def get_eks_node_group_role_map(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, str]:
    """Map node group ARN → IAM role ARN for node groups that have one."""
    if account_id is not None:
        arn_like, orphan_clause = _orphan_node_group_filter(account_id)
        rows = store._fetchall(
            f"""
            SELECT arn, role_arn FROM eks_node_group
            WHERE role_arn IS NOT NULL AND (
                cluster_arn IN (SELECT arn FROM eks_cluster WHERE account_id = ?)
                OR {orphan_clause}
            )
            """,
            [account_id, arn_like],
        )
    else:
        rows = store._fetchall(
            "SELECT arn, role_arn FROM eks_node_group WHERE role_arn IS NOT NULL",
        )
    return dict(rows)


def get_eks_pod_identity_associations(
    store: AccountDataStore, account_id: str | None = None
) -> list[tuple[str, str]]:
    """Return ``(cluster_arn, role_arn)`` pairs for every pod-identity association."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT pi.cluster_arn, pi.role_arn FROM eks_pod_identity_association pi
            JOIN eks_cluster c ON c.arn = pi.cluster_arn
            WHERE c.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            "SELECT cluster_arn, role_arn FROM eks_pod_identity_association",
        )
    return [(cluster_arn, role_arn) for cluster_arn, role_arn in rows if role_arn]
