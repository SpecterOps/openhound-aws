"""AWS asset registration and graph output invariants."""

import inspect
import logging
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from contextvars import copy_context
from functools import wraps
from typing import Any

import dlt

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.app import OpenHound  # type: ignore[import-untyped]
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)

from openhound_aws.collection_errors import (
    CollectionScope,
    collection_scope,
    resource_scope,
    run_failures,
)
from openhound_aws.collection_execution import (
    collection_iter,
    collection_unit,
    resource_cleanup,
    resource_identifier,
    validate_collection_model,
)
from openhound_aws.errors import (
    close_resource,
    command_boundary,
    command_cleanup,
)
from openhound_aws.graph import Edge

logger = logging.getLogger(__name__)


class AWSOpenHound(OpenHound):
    """Apply AWS output invariants to every registered graph asset."""

    def _command(self, operation: str, register: Any, registry: Any) -> Callable:
        def decorator(func: Any) -> Any:
            registered = register(func)
            wrapped = command_boundary(operation, registered)
            for command in registry.registered_commands:
                if command.callback is registered:
                    command.callback = wrapped
            attribute = {
                "collect": "collector",
                "preprocess": "preprocessor",
                "convert": "converter",
            }[operation]
            setattr(
                self, attribute, command_boundary(operation, getattr(self, attribute))
            )
            return wrapped

        return decorator

    def collect(self, **kwargs: Any) -> Callable:
        # The framework omits py.typed.
        from openhound.cli.collect import collect  # type: ignore[import-untyped]

        return self._command("collect", super().collect(**kwargs), collect)

    def preproc(self, **kwargs: Any) -> Callable:
        # The framework omits py.typed.
        from openhound.cli.preproc import preprocess  # type: ignore[import-untyped]

        return self._command("preprocess", super().preproc(**kwargs), preprocess)

    def convert(self, **kwargs: Any) -> Callable:
        # The framework omits py.typed.
        from openhound.cli.convert import convert  # type: ignore[import-untyped]

        lookup = kwargs.get("lookup")
        if lookup is not None:

            def managed_lookup(client: Any) -> Any:
                cleanup = command_cleanup.get()
                if cleanup is not None:
                    cleanup.callback(close_resource, client.close)
                return lookup(client)

            kwargs["lookup"] = managed_lookup
        return self._command("convert", super().convert(**kwargs), convert)

    def _resource(self, factory: Any, *args: Any, **kwargs: Any) -> Callable:
        kwargs["parallelized"] = False

        # Register directly with DLT: the framework's generic resource wrapper
        # swallows ordinary failures and logs their potentially secret values.
        def decorator(func: Any) -> Any:
            @wraps(func)
            def checked(*values: Any, **options: Any) -> Iterator[Any]:
                scope = CollectionScope(
                    failures=run_failures.get(), operation=func.__name__
                )
                # Every generator owns a Context, retained across next()/yield.
                # A suspended item must neither lose its identity on resume nor
                # leak it to another DLT resource in the caller's context.
                context = copy_context()
                context.run(collection_scope.set, scope)

                def resolve_scope() -> bool:
                    with collection_unit(
                        operation="ResolveContext", item=False
                    ) as outcome:
                        context_scope = resource_scope(func, values, options)
                    if outcome.failed:
                        return False
                    collection_scope.set(context_scope)
                    return True

                if not context.run(resolve_scope):
                    return
                cleanup = ExitStack()
                context.run(resource_cleanup.set, cleanup)
                sentinel = object()

                def start() -> Any:
                    with collection_unit(operation=func.__name__, item=False):
                        return func(*values, **options)
                    return None

                def validate(item: Any) -> Any:
                    identity = resource_identifier(item)
                    with collection_unit(
                        identity, operation=func.__name__, item=False
                    ) as outcome:
                        if callable(item):
                            item = item()
                        if item is None:
                            return sentinel
                        identity = resource_identifier(item) or identity
                        with collection_unit(
                            identity, operation=func.__name__, item=False
                        ) as validation:
                            model = kwargs.get("columns")
                            if model is not None and hasattr(model, "model_validate"):
                                validated, item = validate_collection_model(model, item)
                                dumped = validated.model_dump(
                                    by_alias=True, mode="json"
                                )
                                if not isinstance(item, dict):
                                    item = dumped
                        if validation.failed:
                            return sentinel
                    return sentinel if outcome.failed else item

                result = context.run(start)
                iterator = collection_iter(
                    lambda: result if inspect.isgenerator(result) else (result,),
                    operation=func.__name__,
                )
                try:
                    while True:
                        item = context.run(next, iterator, sentinel)
                        if item is sentinel:
                            break
                        item = context.run(validate, item)
                        if item is not sentinel:
                            yield item
                finally:
                    # Also handles consumer cancellation/early generator close.
                    # Per-client callbacks retain their creating item context.
                    try:
                        context.run(iterator.close)
                    finally:
                        context.run(cleanup.close)

            resource = factory(checked, *args, **kwargs)
            self.dlt_resources.append(resource)
            return resource

        return decorator

    def resource(self, *args: Any, **kwargs: Any) -> Callable:
        return self._resource(dlt.resource, *args, **kwargs)

    def transformer(self, *args: Any, **kwargs: Any) -> Callable:
        return self._resource(dlt.transformer, *args, **kwargs)

    def asset(
        self,
        node: NodeDef | None = None,
        edges: list[EdgeDef] | None = None,
        description: str = "Resource model for OpenGraph",
    ):
        """Register an asset whose edge iterator excludes identical node IDs."""
        register = super().asset(node=node, edges=edges, description=description)

        def decorator(model: type[BaseAsset]):
            getter = model.edges.fget

            @wraps(getter)
            def non_self_edges(asset: BaseAsset) -> Iterator[Edge]:
                for edge in getter(asset) or ():
                    if (
                        edge.start.match_by == edge.end.match_by == "id"
                        and edge.start.value == edge.end.value
                    ):
                        logger.warning(
                            "Suppressed self-referencing edge from emitter %s.edges (kind=%s)",
                            type(asset).__name__,
                            edge.kind,
                        )
                        continue
                    yield edge

            model.edges = property(non_self_edges)
            return register(model)

        return decorator
