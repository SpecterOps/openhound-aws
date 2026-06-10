"""Lambda function queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import LambdaData

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def add_lambda_data(store: AccountDataStore, lambda_data: LambdaData) -> None:
    """Replace stored Lambda functions for the account in ``lambda_data['AccountId']``."""
    account_id = lambda_data.get("AccountId", "")
    if not account_id:
        raise ValueError("Lambda data missing required 'AccountId' field")
    with store._db_lock:
        store._con.execute("DELETE FROM lambda_function WHERE account_id = ?", [account_id])
        store._store.ingest_lambda(lambda_data)


def get_lambda_data(store: AccountDataStore, account_id: str) -> LambdaData | None:
    """Return the LambdaData blob for ``account_id``, or ``None`` if never ingested."""
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 'lambda' LIMIT 1",
        [account_id],
    )
    rows = store._fetchall(
        "SELECT blob FROM lambda_function WHERE account_id = ?",
        [account_id],
    )
    if marker is None and not rows:
        return None
    functions = [obj for obj in (store._loads(blob) for (blob,) in rows) if isinstance(obj, dict)]
    return LambdaData(AccountId=account_id, Functions=functions)


def get_lambda_function_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return Lambda function ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "lambda_function", account_id)


def iter_lambda_function_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream Lambda function ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "lambda_function", account_id)


def get_lambda_resource_policies(
    store: AccountDataStore, account_id: str | None = None
) -> dict[str, dict[str, Any]]:
    """Map every Lambda function ARN with a resource policy to its parsed policy."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT arn, resource_policy_blob
            FROM lambda_function
            WHERE account_id = ? AND resource_policy_blob IS NOT NULL
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            """
            SELECT arn, resource_policy_blob
            FROM lambda_function
            WHERE resource_policy_blob IS NOT NULL
            """,
        )
    out: dict[str, dict[str, Any]] = {}
    for arn, blob in rows:
        decoded = store._loads(blob)
        if isinstance(decoded, dict):
            out[arn] = decoded
    return out
