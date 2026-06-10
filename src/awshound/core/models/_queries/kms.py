"""KMS-key queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import KMSData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_kms_data(store: AccountDataStore, kms_data: KMSData) -> None:
    """Replace stored KMS keys for the account encoded in ``kms_data['AccountId']``."""
    account_id = kms_data.get("AccountId", "")
    if not account_id:
        raise ValueError("KMS data missing required 'AccountId' field")
    with store._db_lock:
        store._con.execute("DELETE FROM kms_key WHERE account_id = ?", [account_id])
        store._store.ingest_kms(kms_data)


def get_kms_data(store: AccountDataStore, account_id: str) -> KMSData | None:
    """Return the KMSData blob for ``account_id``, or ``None`` if never ingested."""
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'kms' LIMIT 1",
        [account_id],
    )
    rows = store._fetchall(
        "SELECT blob FROM kms_key WHERE account_id = ?",
        [account_id],
    )
    if marker is None and not rows:
        return None
    keys = [obj for obj in (store._loads(blob) for (blob,) in rows) if isinstance(obj, dict)]
    return KMSData(AccountId=account_id, Keys=keys)


def get_kms_key_arns(store: AccountDataStore, account_id: str | None = None) -> list[str]:
    """Return KMS key ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "kms_key", account_id)


def iter_kms_key_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream KMS key ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "kms_key", account_id)
