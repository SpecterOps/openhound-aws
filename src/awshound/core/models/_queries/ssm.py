"""SSM Parameter Store and managed-instance queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, cast

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import SSMData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_ssm_data(store: AccountDataStore, ssm_data: SSMData) -> None:
    """Replace stored SSM data for the account encoded in ``ssm_data['AccountId']``.

    Parameters arriving without an ``ARN`` get a synthesised one
    (``arn:aws:ssm:{region}:{account_id}:parameter{name}``) so the
    downstream node parser sees consistent IDs.
    """
    account_id = ssm_data.get("AccountId", "")
    if not account_id:
        raise ValueError("SSM data missing required 'AccountId' field")

    params_in: list[dict[str, Any]] = list(ssm_data.get("Parameters", []) or [])
    params_out: list[dict[str, Any]] = []
    for param in params_in:
        if param.get("ARN"):
            params_out.append(param)
            continue
        name = str(param.get("Name") or "")
        region = str(param.get("Region") or "us-east-1")
        if not name:
            continue
        params_out.append({**param, "ARN": f"arn:aws:ssm:{region}:{account_id}:parameter{name}"})
    ssm_data = cast(SSMData, {**ssm_data, "Parameters": params_out})

    with store._db_lock:
        store._con.execute("DELETE FROM ssm_parameter WHERE account_id = ?", [account_id])
        store._con.execute("DELETE FROM ssm_managed_instance WHERE account_id = ?", [account_id])
        store._store.ingest_ssm(ssm_data)


def get_ssm_data(store: AccountDataStore, account_id: str) -> SSMData | None:
    """Return the SSMData blob for ``account_id``, or ``None`` if never ingested."""
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'ssm' LIMIT 1",
        [account_id],
    )
    param_rows = store._fetchall(
        "SELECT blob FROM ssm_parameter WHERE account_id = ?",
        [account_id],
    )
    instance_rows = store._fetchall(
        "SELECT blob FROM ssm_managed_instance WHERE account_id = ?",
        [account_id],
    )
    if marker is None and not param_rows and not instance_rows:
        return None
    params = [obj for obj in (store._loads(blob) for (blob,) in param_rows) if isinstance(obj, dict)]
    instances = [
        obj for obj in (store._loads(blob) for (blob,) in instance_rows) if isinstance(obj, dict)
    ]
    return SSMData(AccountId=account_id, Parameters=params, ManagedInstances=instances)


def get_ssm_managed_instance_ids(
    store: AccountDataStore, account_id: str | None = None
) -> set[str]:
    """Return the set of SSM-managed instance IDs (optionally scoped to one account)."""
    if account_id is not None:
        rows = store._fetchall(
            "SELECT instance_id FROM ssm_managed_instance WHERE account_id = ?",
            [account_id],
        )
    else:
        rows = store._fetchall("SELECT instance_id FROM ssm_managed_instance")
    return {r[0] for r in rows if r[0]}


def get_ssm_parameter_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return SSM parameter ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "ssm_parameter", account_id)


def iter_ssm_parameter_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream SSM parameter ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "ssm_parameter", account_id)
