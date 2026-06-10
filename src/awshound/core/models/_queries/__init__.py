"""Per-service query implementations used by :class:`AccountDataStore`.

Each module here owns the SQL and result-shaping for one AWS service.
:class:`AccountDataStore` keeps the public method names but delegates the
bodies to these modules, which keeps the store's surface concentrated on
the cross-cutting concerns (dict interface, write locking, permissions
cache) and puts each service's read/write logic in a focused file.

Callers should continue to use :class:`AccountDataStore` — the modules in
this package are an implementation detail (hence the leading underscore
on the package name).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore


def fetch_arns(
    store: AccountDataStore, table: str, account_id: str | None = None
) -> list[str]:
    """``SELECT arn FROM <table> [WHERE account_id = ?]`` — return ARN list.

    The shared shape for every service's ``get_*_arns`` accessor: a flat
    list of ARNs optionally scoped to one account.
    """
    if account_id is not None:
        rows = store._fetchall(
            f"SELECT arn FROM {table} WHERE account_id = ?", [account_id]
        )
    else:
        rows = store._fetchall(f"SELECT arn FROM {table}")
    return [r[0] for r in rows]


def stream_arns(
    store: AccountDataStore, table: str, account_id: str | None = None
) -> Iterator[str]:
    """``SELECT arn FROM <table> [WHERE account_id = ?]`` — yield ARNs."""
    if account_id is not None:
        sql = f"SELECT arn FROM {table} WHERE account_id = ?"
        params: list[str] = [account_id]
    else:
        sql = f"SELECT arn FROM {table}"
        params = []
    for (arn,) in store._stream(sql, params):
        yield arn


__all__ = ["fetch_arns", "stream_arns"]
