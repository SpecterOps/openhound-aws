"""AWS-owned call context and lifetime management for collection resources.

SDK calls retain their normal retries. Errors carry only the operation's name
back to the resource/read boundary, even when botocore supplies no such field.
"""

from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar, copy_context
from typing import Any

from openhound_aws.collection_errors import record_failure
from openhound_aws.errors import causes

resource_cleanup: ContextVar[ExitStack | None] = ContextVar(
    "aws_resource_cleanup", default=None
)


def preserve_control_flow(error: BaseException) -> None:
    """Cancellation can be wrapped by DLT or a future; never consume it."""
    for cause in causes(error):
        if isinstance(cause, (KeyboardInterrupt, SystemExit, CancelledError)):
            raise cause


def annotate(error: Exception, service: str, operation: str) -> None:
    preserve_control_flow(error)
    # Exception values and request arguments never enter diagnostics.
    error.aws_collection_operation = f"{service}:{operation}"  # type: ignore[attr-defined]


def operation_name(method: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in method.split("_"))


class CollectionClient:
    """Local facade: annotate failures without changing SDK retry/absence behavior."""

    def __init__(self, client: Any, service: str):
        self.client = client
        self.service = service

    def __getattr__(self, name: str) -> Any:
        target = getattr(self.client, name)
        if not callable(target):
            return target

        def call(*args: Any, **kwargs: Any) -> Any:
            operation = operation_name(name)
            try:
                result = target(*args, **kwargs)
                if name == "get_paginator":
                    return CollectionPaginator(
                        result, self.service, operation_name(args[0])
                    )
                return result
            except Exception as error:
                annotate(error, self.service, operation)
                raise

        return call


class CollectionPaginator:
    def __init__(self, paginator: Any, service: str, operation: str):
        self.paginator = paginator
        self.service = service
        self.operation = operation

    def paginate(self, *args: Any, **kwargs: Any) -> Iterator[Any]:
        try:
            yield from self.paginator.paginate(*args, **kwargs)
        except Exception as error:
            annotate(error, self.service, self.operation)
            raise


def collection_client(context: Any, service: str, **kwargs: Any) -> CollectionClient:
    """Create and close each client within its resource invocation, after reads."""
    try:
        client = context.session.client(service, **kwargs)
    except Exception as error:
        annotate(error, service, "CreateClient")
        raise
    cleanup = resource_cleanup.get()
    close = getattr(client, "close", None)
    if cleanup is not None and callable(close):
        # Cleanup runs after the creating bucket/item scope has ended.
        cleanup.callback(copy_context().run, close_collection_resource, close, service)
    return CollectionClient(client, service)


def close_collection_resource(close: Callable[[], None], service: str) -> None:
    try:
        close()
    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        preserve_control_flow(error)
        record_failure(error, service=service, operation="CloseClient")


@contextmanager
def collection_unit(resource: str | None = None) -> Iterator[None]:
    """End just this item after an ordinary error; its enclosing loop continues."""
    try:
        yield
    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        preserve_control_flow(error)
        record_failure(error, operation="TransformItem", resource=resource)


def _resource_identifier(item: Any) -> str | None:
    """Select identity fields only; never stringify a provider record."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for key in (
            "Arn",
            "arn",
            "ARN",
            "FunctionArn",
            "StackSetARN",
            "StackId",
            "InstanceId",
            "KeyArn",
            "accessEntryArn",
            "principalArn",
            "nodegroupArn",
            "nodegroupName",
            "associationArn",
            "associationId",
            "Id",
            "Name",
        ):
            value = item.get(key)
            if isinstance(value, str):
                return value
        # S3 objects carry their identity separately from their bucket parent.
        bucket_arn = item.get("BucketArn")
        obj = item.get("Object")
        if isinstance(bucket_arn, str) and isinstance(obj, dict):
            object_key = obj.get("Key")
            if isinstance(object_key, str):
                return f"{bucket_arn}/{object_key}"
        # Explicit envelopes emitted by SSM and CloudFormation transformers.
        # Do not search arbitrary nested provider data for diagnostic strings.
        for envelope, keys in (
            ("Parameter", ("ARN", "Name")),
            ("Stack", ("StackId", "StackName")),
            ("InstanceInformation", ("InstanceId",)),
            ("StackSet", ("StackSetARN", "StackSetName")),
        ):
            nested = item.get(envelope)
            if isinstance(nested, dict):
                for key in keys:
                    value = nested.get(key)
                    if isinstance(value, str):
                        return value
        return None
    return getattr(item, "arn", None) or getattr(item, "name", None)


def resource_identifier(item: Any) -> str | None:
    """Identity inspection must not consume the item's own isolation boundary."""
    try:
        return _resource_identifier(item)
    except Exception as error:  # noqa: BLE001 - the enclosing item boundary reports the failure
        preserve_control_flow(error)
        return None
