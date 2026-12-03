"""Collection-scoped, thread-safe failed-call reporting (never used by survey)."""

import inspect
import logging
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock
from typing import Any

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

# Structured authorization failures used by the collected AWS services.
PERMISSION_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "UnauthorizedException",
        "AuthorizationError",
        "AuthorizationErrorException",
        "Forbidden",
        "ForbiddenException",
        "NotAuthorized",
        "NotAuthorizedException",
        "Client.UnauthorizedOperation",
    }
)


def is_permission_error(error: BaseException) -> bool:
    return (
        isinstance(error, ClientError)
        and error.response.get("Error", {}).get("Code") in PERMISSION_CODES
    )


class CollectionFailures:
    """Aggregate distinct safe call contexts without retaining provider payloads."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._calls: Counter[tuple[str, str, str, str, str]] = Counter()

    def record(
        self, operation: str, code: str, account: str, region: str, resource: str
    ) -> None:
        with self._lock:
            self._calls[operation, code, account, region, resource] += 1

    def log_summary(self) -> None:
        with self._lock:
            calls = sorted(self._calls.items())
        if not calls:
            return
        logger.info("AWS failed collection calls:")
        for (operation, code, account, region, resource), count in calls:
            logger.info(
                "operation=%s error_code=%s account=%s region=%s resource=%s count=%s",
                operation,
                code,
                account,
                region,
                resource,
                count,
            )


@dataclass(frozen=True)
class CollectionScope:
    failures: CollectionFailures | None = None
    service: str = "unknown"
    account: str = "unknown"
    region: str = "unknown"
    resource: str = "unknown"


collection_scope: ContextVar[CollectionScope | None] = ContextVar(
    "aws_collection_scope", default=None
)


def resource_scope(
    func: Any, values: tuple[Any, ...], options: dict[str, Any]
) -> CollectionScope:
    """Resolve call context once for the whole resource invocation."""
    arguments = inspect.signature(func).bind(*values, **options).arguments
    auth = arguments.get("auth")
    row = next((value for name, value in arguments.items() if name != "auth"), None)
    service = func.__module__.rsplit(".", 1)[-1]
    service = {
        "account": "ec2",
        "lambda_function": "lambda",
        "resource_explorer": "resource-explorer-2",
    }.get(service, service)
    if row is None and auth is not None:
        row = getattr(auth, "organization_ctx", None)
    account = str(getattr(row, "account_id", "unknown"))
    region = getattr(row, "region_name", None) or getattr(row, "region", None)
    if (
        not region
        and service in {"ec2", "eks", "resource-explorer-2"}
        and auth is not None
    ):
        try:
            context = auth[account]
        except (KeyError, TypeError):
            context = None
        region = getattr(getattr(context, "session", None), "region_name", None)
    return CollectionScope(
        failures=getattr(auth, "failures", None),
        service=service,
        account=account,
        region=str(region or "global"),
        resource=str(
            getattr(row, "arn", None) or getattr(row, "name", None) or "unknown"
        ),
    )


@contextmanager
def bind_scope(scope: CollectionScope) -> Iterator[None]:
    """Do not leak context across generator yields."""
    token = collection_scope.set(scope)
    try:
        yield
    finally:
        collection_scope.reset(token)


def record_failure(
    error: BaseException,
    *,
    service: str | None = None,
    operation: str = "unknown",
    resource: str | None = None,
) -> None:
    """Log allowlisted diagnostic fields, never the exception message/body."""
    scope = collection_scope.get() or CollectionScope()
    code = type(error).__name__
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "Unknown")
        operation = error.operation_name
    if operation in {"AssumeRole", "AssumeRoleWithWebIdentity", "GetCallerIdentity"}:
        service = "sts"
    operation = f"{service or scope.service}:{operation}"
    resource = resource or scope.resource
    account, region = scope.account, scope.region
    parts = resource.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        # A related principal may belong to a different account. The bound
        # collection context identifies where the API call actually ran.
        if region in {"unknown", "global"}:
            region = parts[3] or region
        if account == "unknown":
            account = parts[4] or account
    if scope.resource != "unknown" and resource != scope.resource:
        resource = f"{scope.resource} -> {resource}"
    logger.info(
        "AWS collection is partial: operation=%s error_code=%s account=%s region=%s resource=%s",
        operation,
        code,
        account,
        region,
        resource,
    )
    if scope.failures is not None:
        scope.failures.record(operation, code, account, region, resource)
