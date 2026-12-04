import json
import logging
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import copy_context
from dataclasses import replace
from functools import partial, wraps

import dlt
from botocore.exceptions import (
    ClientError,
)

from openhound_aws.collection_errors import (
    CollectionScope,
    bind_scope,
    collection_scope,
    error_category,
    record_failure,
    run_failures,
)
from openhound_aws.collection_execution import preserve_control_flow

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

    @contextmanager
    def capture(self, attribute: str, *, operation: str) -> Iterator[None]:
        """Keep optional-read failures attached to their owning attribute."""
        try:
            yield
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            self.handle(error, attribute, (), operation=operation)

    def handle(
        self,
        error: Exception,
        attribute: str,
        absence_codes: tuple[str, ...],
        *,
        operation: str,
    ) -> bool:
        preserve_control_flow(error)
        if isinstance(error, ClientError):
            code = error_category(error)
            if code in absence_codes:
                return True
            if isinstance(error.operation_name, str) and re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]{0,79}", error.operation_name
            ):
                operation = error.operation_name
        else:
            code = type(error).__name__
        qualified_operation = f"{self.service}:{operation}"
        self.errors.append(
            {
                "resource_arn": self.arn,
                "operation": qualified_operation,
                "attribute": attribute,
                "error_code": code,
            }
        )
        record_failure(
            error, service=self.service, operation=operation, resource=self.arn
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


def safe_defer(
    func: Callable | None = None, *, resource: Callable | None = None
) -> Callable:
    """Capture explicitly known child context before deferred work starts."""
    if func is None:
        return partial(safe_defer, resource=resource)

    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            preserve_control_flow(error)
            record = args[0] if args and isinstance(args[0], dict) else {}
            scope = collection_scope.get()
            arn = (
                (scope.related_resource if scope else None)
                or record.get("Arn")
                or record.get("arn")
                or record.get("FunctionArn")
                or record.get("KeyMetadata", {}).get("Arn")
                or (args[0] if args and isinstance(args[0], str) else "unknown")
            )
            record_failure(error, resource=arn)
            return None

    @wraps(func)
    def schedule(*args, **kwargs):
        context = copy_context()
        if resource is not None:
            scope = collection_scope.get() or CollectionScope(
                failures=run_failures.get()
            )
            scope = replace(scope, related_resource=resource(*args, **kwargs))
            with bind_scope(scope):
                context = copy_context()
        return dlt.defer(lambda: context.run(wrapper, *args, **kwargs))()

    return schedule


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
