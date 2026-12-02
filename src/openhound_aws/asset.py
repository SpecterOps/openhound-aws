"""AWS asset registration and graph output invariants."""

import inspect
import logging
from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError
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
    bind_scope,
    is_permission_error,
    record_failure,
    resource_scope,
)
from openhound_aws.errors import (
    OperationalError,
    close_resource,
    command_boundary,
    command_cleanup,
    failure_message,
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
        # Register directly with DLT: the framework's generic resource wrapper
        # swallows ordinary failures and logs their potentially secret values.
        def decorator(func: Any) -> Any:
            @wraps(func)
            def checked(*values: Any, **options: Any) -> Iterator[Any]:
                scope = resource_scope(func, values, options)
                try:
                    with bind_scope(scope):
                        result = func(*values, **options)
                    if inspect.isgenerator(result):
                        while True:
                            with bind_scope(scope):
                                try:
                                    item = next(result)
                                except StopIteration:
                                    return
                            yield item
                    else:
                        yield result
                except Exception as error:
                    if isinstance(error, CancelledError):
                        raise
                    if is_permission_error(error):
                        with bind_scope(scope):
                            record_failure(error)
                        return
                    raise OperationalError(
                        f"Resource {func.__name__} failed: {failure_message(error)}"
                    ) from error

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
