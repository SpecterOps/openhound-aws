import json
import logging
from collections.abc import Callable
from functools import wraps

import dlt
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError,
    HTTPClientError,
)

from ..main import app
from ..models import Account, AWSResource

logger = logging.getLogger(__name__)


class ReadErrors:
    """Record failed reads independently of their compatibility fallback values.

    Callers enumerate only codes that establish absence of this attribute.
    An empty tuple means no error establishes attribute absence; resource
    disappearance or an unsupported resource state still leaves it unknown.
    Botocore owns retries; this records the final error after they are exhausted.
    """

    def __init__(self, arn: str, service: str):
        self.arn = arn
        self.service = service
        self.errors: list[dict[str, str]] = []

    def handle(
        self,
        error: ClientError | ConnectionError | HTTPClientError,
        attribute: str,
        absence_codes: tuple[str, ...],
        *,
        operation: str,
    ) -> bool:
        if isinstance(error, ClientError):
            code = error.response.get("Error", {}).get("Code", "Unknown")
            if code in absence_codes:
                return True
            operation = error.operation_name
        else:
            code = type(error).__name__
        operation = f"{self.service}:{operation}"
        self.errors.append(
            {
                "resource_arn": self.arn,
                "operation": operation,
                "attribute": attribute,
                "error_code": code,
            }
        )
        logger.warning(
            "AWS collection is partial: resource=%s operation=%s attribute=%s error_code=%s",
            self.arn,
            operation,
            attribute,
            code,
        )
        return False

    @property
    def fields(self) -> dict:
        if not self.errors:
            return {}
        return {
            "CollectionErrors": json.dumps(self.errors),
            "CollectionPartial": bool(self.errors),
            "UnknownAttributes": sorted({e["attribute"] for e in self.errors}),
        }


def safe_defer(func: Callable) -> Callable:
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except (BotoCoreError, ClientError) as error:
            record = args[0] if args and isinstance(args[0], dict) else {}
            arn = (
                record.get("Arn")
                or record.get("arn")
                or record.get("FunctionArn")
                or record.get("KeyMetadata", {}).get("Arn")
                or "unknown"
            )
            operation = (
                error.operation_name if isinstance(error, ClientError) else "unknown"
            )
            code = (
                error.response.get("Error", {}).get("Code", "Unknown")
                if isinstance(error, ClientError)
                else type(error).__name__
            )
            logger.warning(
                "AWS collection is partial: resource=%s operation=%s error_code=%s; skipping deferred resource %s",
                arn,
                operation,
                code,
                func.__name__,
            )
            return None

    return dlt.defer(wrapper)


def _account_id(account: Account | dict) -> str:
    if isinstance(account, dict):
        return account["AccountId"]
    return account.account_id


@app.transformer(
    name=lambda args: f"{args['resource_type'].replace(':', '_')}_resource_identity",
    table_name="resources_with_identities",
    columns=AWSResource,
)
def resource_identity(
    resource,
    resource_type: str,
):
    """Project collected identities locally; no AWS reads are made."""
    if not resource.arn:
        return
    yield {
        "arn": resource.arn,
        "owning_account_id": resource.account_id,
        "region": getattr(resource, "region", "global"),
        "service": resource.service,
        "resource_type": resource.resource_type,
    }
