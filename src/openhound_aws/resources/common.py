from typing import Callable

import dlt

from ..main import app
from ..models import Account, AWSResource


def _account_id(account: Account | dict) -> str:
    if isinstance(account, dict):
        return account["AccountId"]
    return account.account_id


def yield_with_hints(row: dict, columns: Callable, table: str):
    yield dlt.mark.with_hints(
        row, dlt.mark.make_hints(columns=columns, table_name=table)
    )


@app.transformer(
    name=lambda args: (
        f"{args['resource_type'].replace(':', '_')}_resource_identity"
    ),
    table_name="resources_with_identities",
    columns=AWSResource,
)
def resource_identity(
    resource,
    resource_type: str,
):
    yield {
        "arn": resource.arn,
        "owning_account_id": resource.account_id,
        "region": getattr(resource, "region", "global"),
        "service": resource.service,
        "resource_type": resource.resource_type,
    }
