"""AWS asset registration and graph output invariants."""

import inspect
import logging
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from functools import partial, wraps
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
    bind_scope,
    record_failure,
    resource_scope,
    run_failures,
)
from openhound_aws.collection_execution import (
    preserve_control_flow,
    resource_cleanup,
    resource_identifier,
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
                try:
                    scope = resource_scope(func, values, options)
                except Exception as error:  # noqa: BLE001 - context resolution is collection work
                    preserve_control_flow(error)
                    with bind_scope(scope):
                        record_failure(error, operation="ResolveContext")
                    return
                result = None
                cleanup = ExitStack()

                def invoke(call: Callable[[], Any]) -> Any:
                    with bind_scope(scope):
                        token = resource_cleanup.set(cleanup)
                        try:
                            return call()
                        finally:
                            resource_cleanup.reset(token)

                try:
                    result = invoke(lambda: func(*values, **options))
                    iterator = (
                        result if inspect.isgenerator(result) else iter((result,))
                    )
                    while True:
                        try:
                            item = invoke(lambda: next(iterator))
                        except StopIteration:
                            break
                        item_resource = resource_identifier(item)
                        try:
                            if callable(item):
                                item = invoke(item)
                            if item is None:
                                continue
                            # Deferred reads can supply the identity only when
                            # resolved. Keep it before validation/serialization.
                            item_resource = resource_identifier(item) or item_resource
                            model = kwargs.get("columns")
                            if model is not None and hasattr(model, "model_validate"):
                                validated = invoke(partial(model.model_validate, item))
                                dumped = invoke(
                                    partial(validated.model_dump, by_alias=True)
                                )
                                # Preserve the provider shape and let DLT apply
                                # its configured schema contract. A model must
                                # be serialized before DLT builds a derived type.
                                if not isinstance(item, dict):
                                    item = dumped
                        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
                            preserve_control_flow(error)
                            with bind_scope(scope):
                                record_failure(
                                    error,
                                    operation=func.__name__,
                                    resource=item_resource,
                                )
                            continue
                        yield item
                except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
                    preserve_control_flow(error)
                    with bind_scope(scope):
                        record_failure(error, operation=func.__name__)
                finally:
                    with bind_scope(scope):
                        try:
                            if inspect.isgenerator(result):
                                result.close()
                        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
                            preserve_control_flow(error)
                            record_failure(error, operation="CloseIterator")
                        finally:
                            cleanup.close()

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
