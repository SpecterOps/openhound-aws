"""CloudFormation stack and resource queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, cast

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import CloudFormationData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_cloudformation_data(store: AccountDataStore, cf_data: CloudFormationData) -> None:
    """Replace stored CloudFormation stacks for the account in ``cf_data['AccountId']``.

    Missing/empty ``AccountId`` silently no-ops to match legacy behaviour
    (CFN ingest historically tolerated incomplete payloads).
    """
    account_id = cf_data.get("AccountId", "")
    if not account_id:
        return
    with store._db_lock:
        store._con.execute(
            "DELETE FROM cloudformation_resource WHERE stack_arn IN "
            "(SELECT arn FROM cloudformation_stack WHERE account_id = ?)",
            [account_id],
        )
        store._con.execute(
            "DELETE FROM cloudformation_stack WHERE account_id = ?",
            [account_id],
        )
        store._store.ingest_cloudformation(cf_data)


def get_cloudformation_data(
    store: AccountDataStore, account_id: str
) -> CloudFormationData | None:
    """Return the CloudFormationData blob for ``account_id``, or ``None`` if absent."""
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'cloudformation' LIMIT 1",
        [account_id],
    )
    rows = store._fetchall(
        "SELECT arn, region, blob FROM cloudformation_stack WHERE account_id = ?",
        [account_id],
    )
    if marker is None and not rows:
        return None
    stacks: list[dict[str, Any]] = []
    region: str | None = None
    for _arn, stack_region, blob in rows:
        decoded = store._loads(blob)
        if isinstance(decoded, dict):
            stacks.append(decoded)
            region = stack_region or region
    out: CloudFormationData = {"AccountId": account_id, "Stacks": cast(Any, stacks)}
    if region:
        out["Region"] = region
    return out


def get_cloudformation_stack_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return CloudFormation stack ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "cloudformation_stack", account_id)


def iter_cloudformation_stack_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream CloudFormation stack ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "cloudformation_stack", account_id)


def get_cloudformation_stack_resources(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, list[str]]:
    """Map stack ARN → list of ``PhysicalResourceId`` strings."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT r.stack_arn, r.physical_id
            FROM cloudformation_resource r
            JOIN cloudformation_stack s ON s.arn = r.stack_arn
            WHERE s.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            "SELECT stack_arn, physical_id FROM cloudformation_resource",
        )
    out: dict[str, list[str]] = {}
    for stack_arn, physical_id in rows:
        if physical_id:
            out.setdefault(stack_arn, []).append(physical_id)
    return out
