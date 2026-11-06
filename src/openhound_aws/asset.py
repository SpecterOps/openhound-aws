"""AWS asset registration and graph output invariants."""

from collections.abc import Iterator
from functools import wraps

from openhound.core.app import OpenHound
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef

from openhound_aws.graph import Edge


class AWSOpenHound(OpenHound):
    """Apply AWS output invariants to every registered graph asset."""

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
                        continue
                    yield edge

            model.edges = property(non_self_edges)
            return register(model)

        return decorator
