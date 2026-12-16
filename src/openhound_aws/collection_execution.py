"""AWS-owned call context and lifetime management for collection resources.

SDK calls retain their normal retries. Errors carry only the operation's name
back to the resource/read boundary, even when botocore supplies no such field.
"""

import json
from collections.abc import Callable, Generator, Iterable, Iterator
from concurrent.futures import CancelledError
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, replace
from typing import Any, get_args, get_origin

from pydantic import BaseModel, TypeAdapter

from openhound_aws.collection_errors import (
    CollectionScope,
    bind_scope,
    collection_scope,
    record_failure,
    run_failures,
)
from openhound_aws.errors import causes

resource_cleanup: ContextVar[ExitStack | None] = ContextVar(
    "aws_resource_cleanup", default=None
)


collection_handler: ContextVar[Callable[[Exception], bool | None] | None] = ContextVar(
    "aws_collection_handler", default=None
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
        try:
            # Paginator lookup is setup for the requested AWS operation. Defer
            # even method discovery until its arguments establish that context.
            target = (
                (lambda *args, **kwargs: self.client.get_paginator(*args, **kwargs))
                if name == "get_paginator"
                else getattr(self.client, name)
            )
        except Exception as error:
            annotate(error, self.service, operation_name(name))
            raise
        if not callable(target):
            return target

        def call(*args: Any, **kwargs: Any) -> Any:
            operation = operation_name(
                (args[0] if args else kwargs["operation_name"])
                if name == "get_paginator"
                else name
            )
            try:
                result = target(*args, **kwargs)
                if name == "get_paginator":
                    return CollectionPaginator(result, self.service, operation)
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
    if cleanup is not None:
        cleanup.callback(
            copy_context().run,
            close_collection_resource,
            client,
            service,
            method="close",
        )
    return CollectionClient(client, service)


def close_collection_resource(
    resource: Any, service: str, *, method: str | None = None
) -> None:
    """Isolate both cleanup discovery and invocation, retaining the owner scope."""
    with collection_unit(
        operation="CloseClient",
        item=False,
        on_error=lambda error: record_failure(
            error, service=service, operation="CloseClient"
        ),
    ):
        close = getattr(resource, method, None) if method else resource
        if callable(close):
            close()


@dataclass
class BoundaryResult:
    """Outcome only; never retain exception values or provider responses."""

    failed: bool = False
    absent: bool = False


@contextmanager
def collection_unit(
    resource: str | None = None,
    *,
    operation: str = "TransformItem",
    item: bool = True,
    account: str | None = None,
    region: str | None = None,
    on_error: Callable[[Exception], bool | None] | None = None,
) -> Iterator[BoundaryResult]:
    """Bind identity *before* work and end only this ordinary failing unit.

    Item, optional read, validation, deferred and cleanup boundaries all use
    this mechanism. Callers express the independent unit, never catch ordinary
    exceptions themselves. Nested item identities keep their known parent.
    """
    scope = collection_scope.get() or CollectionScope(failures=run_failures.get())
    scope = replace(
        scope, account=account or scope.account, region=region or scope.region
    )
    if resource:
        parent = scope.resource
        if (
            item
            and scope.item_resource
            and scope.item_resource != resource
            and parent == "unknown"
        ):
            parent = scope.item_resource
        scope = replace(
            scope,
            resource=parent,
            related_resource=resource,
            item_resource=resource if item else scope.item_resource,
        )
    result = BoundaryResult()
    handler = on_error or collection_handler.get()
    handler_token = collection_handler.set(handler)
    with bind_scope(scope):
        try:
            yield result
        except Exception as error:  # noqa: BLE001 - isolate all ordinary collection failures
            preserve_control_flow(error)
            result.failed = True
            if handler is None:
                record_failure(error, operation=operation, resource=resource)
            else:
                result.absent = bool(handler(error))
        finally:
            collection_handler.reset(handler_token)


def collection_iter(
    source: Callable[..., Iterable[Any]],
    *,
    resource: str | None = None,
    operation: str = "Enumerate",
    on_error: Callable[[Exception], bool | None] | None = None,
) -> Generator[Any]:
    """Stream earlier output; stop a failed iterator once, then return to caller.

    Use a factory so iterator/paginator setup is covered too. Processing of each
    yielded item belongs in collection_unit, allowing later siblings to run.
    """
    iterator = None
    try:
        with collection_unit(
            resource, operation=operation, on_error=on_error, item=False
        ):
            iterator = iter(source())
            sentinel = object()
            while True:
                item = next(iterator, sentinel)
                if item is sentinel:
                    break
                yield item
    finally:
        with collection_unit(
            resource, operation="CloseIterator", on_error=on_error, item=False
        ):
            close = getattr(iterator, "close", None)
            if callable(close):
                close()


def validate_collection_model(
    model: Any, item: Any, *, _errors: list[dict[str, str]] | None = None
) -> tuple[Any, Any]:
    """Validate independent list members before validating a composite model.

    A malformed inline policy, tag or version must not discard its principal,
    key or healthy siblings. Policy documents themselves remain indivisible:
    this walks declared model list fields, never arbitrary document contents.
    """
    if not isinstance(item, dict):
        return model.model_validate(item), item
    normalized = dict(item)
    errors: list[dict[str, str]] = []
    for name, field in model.model_fields.items():
        # Selecting a default policy version is part of interpreting one policy
        # document. Removing an invalid version could fabricate an empty policy.
        if name in {
            "policy_version_list",
            "policy",
            "policy_document",
            "document",
            "assume_role_policy_document",
        }:
            continue
        annotation = field.annotation
        envelope = next(
            (
                a
                for a in (annotation, *get_args(annotation))
                if isinstance(a, type) and issubclass(a, BaseModel)
            ),
            None,
        )
        key = field.alias or name
        if envelope is not None and isinstance(normalized.get(key), dict):
            _, normalized[key] = validate_collection_model(
                envelope, normalized[key], _errors=errors
            )
            continue
        if get_origin(annotation) is not list:
            annotation = next(
                (a for a in get_args(annotation) if get_origin(a) is list), None
            )
        if annotation is None or get_origin(annotation) is not list:
            continue
        key = field.alias or name
        values = normalized.get(key)
        if not isinstance(values, list):
            continue
        element = get_args(annotation)[0]
        adapter = TypeAdapter(element)
        retained = []
        parent = resource_identifier(item)

        def failed(error: Exception, parent=parent, errors=errors, name=name) -> None:
            from openhound_aws.collection_errors import error_category

            identity = (
                collection_scope.get() or CollectionScope()
            ).related_resource or parent
            record_failure(error, operation="ValidateItem", resource=identity)
            errors.append(
                {
                    "resource_arn": identity or "unknown",
                    "operation": f"{(collection_scope.get() or CollectionScope()).service}:ValidateItem",
                    "attribute": name,
                    "error_code": error_category(error),
                }
            )

        for value in collection_iter(lambda values=values: values):
            # Only actual ARN parents add a diagnostic parent path. An account
            # metadata field is already represented by the account scope.
            scope = collection_scope.get() or CollectionScope(
                failures=run_failures.get()
            )
            if parent and parent.startswith("arn:"):
                scope = replace(scope, resource=parent)
            with (
                bind_scope(scope),
                collection_unit(
                    # Scalars in structured lists are payload, never identity.
                    (
                        resource_identifier(value, strings=element is str)
                        if isinstance(value, (dict, BaseModel))
                        or (element is str and isinstance(value, str))
                        else None
                    )
                    or parent,
                    operation="ValidateItem",
                    on_error=failed,
                ),
            ):
                if isinstance(element, type) and issubclass(element, BaseModel):
                    validated, child = validate_collection_model(
                        element, value, _errors=errors
                    )
                else:
                    validated = adapter.validate_python(value)
                    child = value
                adapter.dump_python(validated, mode="json", warnings="error")
                retained.append(child)
        normalized[key] = retained
    if _errors is not None:
        _errors.extend(errors)
    if errors and "collection_partial" in model.model_fields:
        normalized["CollectionPartial"] = True
        normalized["CollectionErrors"] = json.dumps(
            [*json.loads(normalized.get("CollectionErrors", "[]")), *errors]
        )
        normalized["UnknownAttributes"] = sorted(
            {
                *normalized.get("UnknownAttributes", []),
                *(e["attribute"] for e in errors),
            }
        )
    return model.model_validate(normalized), normalized


def _resource_identifier(item: Any) -> str | None:
    """Select identity fields only; never stringify a provider record."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        # Read identity without running a provider mapping's processing hooks.
        # An overridden get/keys may itself be the failing item operation.
        get = lambda key: dict.get(item, key)
        resource = get("Resource")
        if isinstance(resource, dict):
            child = dict.get(resource, "PhysicalResourceId") or dict.get(
                resource, "LogicalResourceId"
            )
            if isinstance(child, str):
                return child
        entity, policy = get("EntityArn"), get("PolicyName")
        if isinstance(entity, str) and isinstance(policy, str):
            return f"{entity}/{policy}"
        for key in (
            "resource_arn",
            "role_arn",
            "Arn",
            "arn",
            "ARN",
            "PrincipalArn",
            "FunctionArn",
            "StackSetARN",
            "StackSetName",
            "StackSetId",
            "StackId",
            "InstanceId",
            "KeyArn",
            "PolicyArn",
            "PolicyName",
            "VersionId",
            "AliasArn",
            "AliasName",
            "Key",
            "ChildId",
            "RegionName",
            "PhysicalResourceId",
            "LogicalResourceId",
            "accessEntryArn",
            "principalArn",
            "nodegroupArn",
            "nodegroupName",
            "associationArn",
            "associationId",
            "Id",
            "Name",
        ):
            value = get(key)
            if isinstance(value, str):
                return value
        # S3 objects carry their identity separately from their bucket parent.
        bucket_arn = get("BucketArn")
        obj = get("Object")
        if isinstance(bucket_arn, str) and isinstance(obj, dict):
            object_key = dict.get(obj, "Key")
            if isinstance(object_key, str):
                return f"{bucket_arn}/{object_key}"
        # Explicit envelopes emitted by SSM and CloudFormation transformers.
        # Do not search arbitrary nested provider data for diagnostic strings.
        for envelope, keys in (
            ("Organization", ("Arn", "Id")),
            ("Parameter", ("ARN", "Name")),
            ("Stack", ("StackId", "StackName")),
            ("InstanceInformation", ("InstanceId",)),
            ("StackSet", ("StackSetARN", "StackSetName")),
        ):
            nested = get(envelope)
            if isinstance(nested, dict):
                for key in keys:
                    value = dict.get(nested, key)
                    if isinstance(value, str):
                        return value
        account_id = get("AccountId")
        return account_id if isinstance(account_id, str) else None
    return (
        getattr(item, "arn", None)
        or getattr(item, "name", None)
        or getattr(item, "policy_arn", None)
        or getattr(item, "policy_name", None)
        or getattr(item, "account_id", None)
    )


def resource_identifier(item: Any, *, strings: bool = False) -> str | None:
    """Select identity for the declared item shape without processing it.

    Raw strings only identify resources at explicitly scalar inventory sites;
    a string where a mapping/model is expected is untrusted provider payload.
    """
    if isinstance(item, str) and not strings:
        return None
    try:
        return _resource_identifier(item)
    except Exception as error:  # noqa: BLE001 - the enclosing item boundary reports the failure
        preserve_control_flow(error)
        return None
