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
from openhound_aws.collection_execution import (
    collection_unit,
    preserve_control_flow,
    resource_identifier,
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

    @contextmanager
    def capture(
        self,
        attribute: str,
        *,
        operation: str,
        absence_codes: tuple[str, ...] = (),
        resource: str | None = None,
    ) -> Iterator:
        """One independent attribute read, with its identity bound for cleanup."""
        with collection_unit(
            resource or self.arn,
            item=False,
            operation=operation,
            on_error=lambda error: self.handle(
                error,
                attribute,
                absence_codes,
                operation=operation,
                resource=resource
                or (
                    scope.related_resource
                    if (scope := collection_scope.get())
                    else None
                ),
            ),
        ) as result:
            yield result

    def read(
        self,
        attribute: str,
        call: Callable,
        *,
        operation: str,
        default=None,
        absence_codes: tuple[str, ...] = (),
        project: Callable | None = None,
    ):
        """Read and project within one boundary; failures use the known fallback."""
        with self.capture(attribute, operation=operation, absence_codes=absence_codes):
            result = call()
            return project(result) if project is not None else result
        return default

    def handle(
        self,
        error: Exception,
        attribute: str,
        absence_codes: tuple[str, ...],
        *,
        operation: str,
        resource: str | None = None,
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
            error,
            service=self.service,
            operation=operation,
            resource=resource or self.arn,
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
        record = args[0] if args else None
        scope = collection_scope.get()
        identity = (scope.related_resource if scope else None) or resource_identifier(
            record
        )
        with collection_unit(identity, item=False):
            return func(*args, **kwargs)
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
