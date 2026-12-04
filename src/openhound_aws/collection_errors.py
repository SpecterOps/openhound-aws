"""Collection-scoped, thread-safe failed-call reporting (never used by survey)."""

import inspect
import logging
import re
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


def error_category(error: BaseException) -> str:
    code = (
        error.response.get("Error", {}).get("Code", "Unknown")
        if isinstance(error, ClientError)
        else type(error).__name__
    )
    return (
        code
        if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.]{1,80}", code)
        else type(error).__name__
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

    @property
    def calls(self) -> dict[tuple[str, str, str, str, str], int]:
        with self._lock:
            return dict(self._calls)

    @property
    def accounts(self) -> set[str]:
        return {key[2] for key in self.calls}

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
    operation: str = "unknown"
    account: str = "unknown"
    region: str = "unknown"
    resource: str = "unknown"
    related_resource: str | None = None
    item_resource: str | None = None


run_failures: ContextVar[CollectionFailures | None] = ContextVar(
    "aws_run_failures", default=None
)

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
        failures=getattr(auth, "failures", None) or run_failures.get(),
        operation=func.__name__,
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
    # Import locally: execution utilities also depend on this reporter.
    from openhound_aws.collection_execution import preserve_control_flow

    preserve_control_flow(error)
    if not isinstance(error, Exception):
        raise error
    scope = collection_scope.get() or CollectionScope(failures=run_failures.get())
    code = type(error).__name__
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "Unknown")
        if isinstance(error.operation_name, str) and error.operation_name:
            operation = error.operation_name
    if operation in {"AssumeRole", "AssumeRoleWithWebIdentity", "GetCallerIdentity"}:
        service = "sts"
    qualified = getattr(error, "aws_collection_operation", None)
    if operation == "unknown":
        operation = scope.operation
    operation = (
        f"{service or scope.service}:{operation}"
        if isinstance(error, ClientError)
        and isinstance(error.operation_name, str)
        and error.operation_name
        else qualified or f"{service or scope.service}:{operation}"
    )
    # Provider error codes and operation names are not trusted diagnostic text.
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", str(operation)):
        operation = f"{scope.service}:unknown"
    if not re.fullmatch(r"[A-Za-z0-9_.]{1,80}", str(code)):
        code = type(error).__name__
    resource = resource or scope.related_resource or scope.resource
    account, region = scope.account, scope.region
    parts = resource.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        # A related principal may belong to a different account. The bound
        # collection context identifies where the API call actually ran.
        if region in {"unknown", "global"}:
            region = parts[3] or region
        if account == "unknown":
            account = parts[4] or account

    def safe_identifier(value: str) -> str:
        return (
            value
            if re.fullmatch(r"[A-Za-z0-9_:/.*@+=, -]{1,512}", value)
            else "unknown"
        )

    account, region, resource = map(safe_identifier, (account, region, resource))
    parent_resource = safe_identifier(scope.resource)
    if parent_resource != "unknown" and resource != parent_resource:
        # Sanitize provider identifiers independently. The separator is trusted
        # diagnostic text, and must not erase distinct parent call contexts.
        resource = f"{parent_resource} -> {resource}"
    from openhound_aws.errors import failure_message

    logger.info(
        "AWS collection is partial: operation=%s error_code=%s account=%s region=%s resource=%s; %s",
        operation,
        code,
        account,
        region,
        resource,
        failure_message(error),
    )
    if scope.failures is not None:
        scope.failures.record(operation, code, account, region, resource)
