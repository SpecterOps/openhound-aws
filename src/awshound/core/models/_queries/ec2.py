"""EC2 instance and volume queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import EC2Data

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_ec2_data(store: AccountDataStore, ec2_data: EC2Data) -> None:
    """Replace stored EC2 instances + volumes for the account in ``ec2_data['AccountId']``."""
    account_id = ec2_data.get("AccountId", "")
    if not account_id:
        raise ValueError("EC2 data missing required 'AccountId' field")
    with store._db_lock:
        store._con.execute(
            "DELETE FROM ec2_instance_volume WHERE instance_arn IN "
            "(SELECT arn FROM ec2_instance WHERE account_id = ?)",
            [account_id],
        )
        store._con.execute("DELETE FROM ec2_instance WHERE account_id = ?", [account_id])
        store._store.ingest_ec2(ec2_data)


def get_ec2_data(store: AccountDataStore, account_id: str) -> EC2Data | None:
    """Return the EC2Data blob for ``account_id``, or ``None`` if never ingested.

    The collection_status marker disambiguates "ingested but empty" from
    "never ingested" — without it, every account would falsely report no
    EC2 data after a clean run with zero instances.
    """
    rows = store._fetchall(
        "SELECT instance_id, region, blob FROM ec2_instance WHERE account_id = ?",
        [account_id],
    )
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'ec2' LIMIT 1",
        [account_id],
    )
    if marker is None and not rows:
        return None
    instances: list[dict[str, Any]] = []
    for _instance_id, _region, blob in rows:
        decoded = store._loads(blob)
        if isinstance(decoded, dict):
            instances.append(decoded)
    return EC2Data(AccountId=account_id, Instances=instances)


def get_ec2_instance_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return EC2 instance ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "ec2_instance", account_id)


def iter_ec2_instance_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream EC2 instance ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "ec2_instance", account_id)


def get_ec2_instance_volume_arns(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, list[str]]:
    """Map every EC2 instance ARN to the EBS volume ARNs attached to it."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT iv.instance_arn, iv.volume_arn
            FROM ec2_instance_volume iv
            JOIN ec2_instance i ON i.arn = iv.instance_arn
            WHERE i.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT instance_arn, volume_arn FROM ec2_instance_volume")
    out: dict[str, list[str]] = {}
    for instance_arn, volume_arn in rows:
        out.setdefault(instance_arn, []).append(volume_arn)
    return out
