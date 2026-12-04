"""Secret-safe reporting at AWS command and deferred execution seams."""

import logging
import re
import sys
import traceback
from collections.abc import Callable
from concurrent.futures import CancelledError
from contextlib import ExitStack
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
from typing import Any

import click
import openhound.core.clients.bloodhound as bh_client  # type: ignore[import-untyped]
import requests
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError,
    HTTPClientError,
)
from dlt.common.configuration.exceptions import (
    ConfigFieldMissingException,
    ConfigValueCannotBeCoercedException,
    LookupTrace,
)

logger = logging.getLogger(__name__)
command_cleanup: ContextVar[ExitStack | None] = ContextVar(
    "aws_command_cleanup", default=None
)


class OperationalError(RuntimeError):
    """An actionable message constructed by the collector, without raw payloads."""


class ConfigurationValueError(OperationalError, ValueError):
    """A safe collector validation error retaining the ValueError contract."""


def suppress_sdk_logging() -> None:
    """Keep credentials and response bodies out of AWS command diagnostics."""

    def suppress(sdk_logger: logging.Logger) -> None:
        # Parent logger filters/disabled flags do not apply to child records.
        # Set existing children too; future loggers inherit their parent's level.
        sdk_logger.setLevel(logging.CRITICAL + 1)
        for child in sdk_logger.getChildren():
            suppress(child)

    # SDK and transport records can contain signed headers, provider output or
    # response bodies even when the collector's exception reporting is safe.
    # Keep our own value-free diagnostics enabled at the requested log level.
    for namespace in ("boto3", "botocore", "s3transfer", "urllib3"):
        suppress(logging.getLogger(namespace))


def causes(error: BaseException) -> list[BaseException]:
    """Follow DLT and Python cause chains, including suppressed framework causes."""
    result = []
    while error not in result:
        result.append(error)
        nested = (
            getattr(error, "exception", None) or error.__cause__ or error.__context__
        )
        if isinstance(nested, StopIteration) and error.__cause__ is None:
            break
        if not isinstance(nested, BaseException):
            break
        error = nested
    return result


def failure_message(error: Exception) -> str:
    """Describe known failures without rendering arbitrary exception values."""
    chain = causes(error)
    for cause in chain:
        if isinstance(cause, OperationalError):
            return str(cause)
        if isinstance(cause, ConfigFieldMissingException):
            # Field names originate in the typed spec; never render provider traces.
            keys = []
            for field in sorted(cause.fields):
                traces = cause.traces[field]
                key = next(
                    (trace.key for trace in traces if isinstance(trace, LookupTrace)),
                    field,
                )
                keys.append(f"{key.lower().replace('__', '.')} ({key})")
            fields = ", ".join(keys)
            return f"Missing required configuration: {fields}. Set the corresponding TOML keys or environment variables."
        if isinstance(cause, ConfigValueCannotBeCoercedException):
            return f"Invalid configuration for {cause.field_name}. Check the declared type in TOML or its environment override."
        if isinstance(cause, ClientError):
            code = str(cause.response.get("Error", {}).get("Code", "AWSAPIError"))
            code = (
                code
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9.]{0,79}", code)
                else "AWSAPIError"
            )
            operation = cause.operation_name
            operation = (
                operation
                if isinstance(operation, str)
                and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,79}", operation)
                else "AWS request"
            )
            return f"{operation} failed ({code}). Check AWS credentials, permissions and role trust; retry after resolving the reported AWS error."
        if isinstance(cause, (ConnectionError, HTTPClientError)):
            return f"{type(cause).__name__}. Check AWS endpoint, region, network, proxy and TLS connectivity; retry after restoring connectivity."
        if isinstance(cause, BotoCoreError):
            return f"{type(cause).__name__}. Check the AWS profile/provider configuration, refresh SSO or temporary credentials, and verify endpoint, region and network connectivity."
        if isinstance(cause, bh_client.BloodHoundHTTPError):
            status_code = cause.code if isinstance(cause.code, int) else None
            if status_code == 401:
                return "BloodHound HTTP 401. Check destination.bloodhoundenterprise.token_id and token_key credentials."
            if status_code == 403:
                return "BloodHound HTTP 403. Check destination token permissions for ingestion and collector operations."
            if status_code == 429 or (
                status_code is not None and 500 <= status_code <= 599
            ):
                return f"BloodHound HTTP {status_code}. Retry after checking destination availability and rate limits."
            return "BloodHound API request failed. Check destination configuration, API compatibility and server availability."
        if isinstance(cause, requests.RequestException):
            return f"{type(cause).__name__}. Check the destination URL, network, proxy and TLS configuration; retry after restoring connectivity."
        if isinstance(cause, OSError):
            return f"{type(cause).__name__}. Check input/output paths, file permissions, available disk space and file locks."
    return f"{type(chain[-1]).__name__}. Enable DEBUG logging for diagnostic locations; check input data and configuration, or report this failure."


def report_failure(operation: str, error: Exception) -> None:
    """Log one message and value-free diagnostic frames, never source lines/locals."""
    logger.error("AWS %s failed: %s", operation, failure_message(error))
    for cause in causes(error):
        frames = traceback.extract_tb(cause.__traceback__)
        locations = " -> ".join(
            f"{Path(frame.filename).name}:{frame.name}:{frame.lineno}"
            for frame in frames
        )
        logger.debug(
            "AWS %s diagnostic: %s at %s",
            operation,
            type(cause).__name__,
            locations or "no Python frame",
        )


def close_resource(close: Callable[[], None]) -> None:
    """Close command-owned resources without replacing a primary failure."""
    primary_error = sys.exception()
    try:
        close()
    except Exception as error:  # cleanup must preserve primary failures
        if primary_error is None:
            raise
        logger.warning(
            "AWS resource cleanup failed (%s); preserving the original run failure",
            type(error).__name__,
        )


def command_boundary(operation: str, func: Callable[..., Any]) -> Callable[..., Any]:
    """Protect complete registered AWS commands while retaining parser semantics."""

    @wraps(func)
    def run(*args: Any, **kwargs: Any) -> Any:
        suppress_sdk_logging()
        try:
            with ExitStack() as cleanup:
                token = command_cleanup.set(cleanup)
                try:
                    return func(*args, **kwargs)
                finally:
                    command_cleanup.reset(token)
        except (click.ClickException, click.exceptions.Exit, CancelledError):
            raise
        except Exception as error:  # noqa: BLE001 - final AWS command failure boundary
            for cause in causes(error):
                if isinstance(cause, (KeyboardInterrupt, SystemExit, CancelledError)):
                    raise cause
            report_failure(operation, error)
            raise click.exceptions.Exit(1) from None

    return run
