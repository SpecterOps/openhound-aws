from typing import Callable

import dlt

from ..models import Account


def _account_id(account: Account | dict) -> str:
    if isinstance(account, dict):
        return account["AccountId"]
    return account.account_id


def yield_with_hints(row: dict, columns: Callable, table: str):
    yield dlt.mark.with_hints(
        row, dlt.mark.make_hints(columns=columns, table_name=table)
    )
