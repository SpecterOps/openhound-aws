"""Models that stream the awshound engine's precomputed graph through convert.

The preprocessing step (see ``openhound_aws.engine``) runs the vendored
awshound policy-evaluation engine over the collected raw tables and
materializes its output as two synthetic raw tables in the collection
directory: ``graph_nodes`` (one row per OpenGraph node) and ``graph_edges``
(one row per OpenGraph edge). Node ids and edge endpoints are already
colon-encoded for BloodHound by the engine writer.

These models are intentionally dumb pipes: convert reads the rows back and
re-emits them unchanged as OpenGraph entities.
"""

from collections.abc import Iterator
from dataclasses import dataclass, field

from openhound.core.asset import BaseAsset
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge, EdgePath
from openhound_aws.main import app


@dataclass
class EngineNode:
    """Pre-built OpenGraph node row produced by the awshound engine."""

    id: str
    kinds: list[str]
    properties: dict = field(default_factory=dict)


@app.asset(
    description=(
        "Precomputed OpenGraph node produced by the awshound engine during "
        "preprocessing. Carries the node id (colon-encoded ARN), kinds, and "
        "the full node property map."
    ),
)
class GraphNode(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    kinds: list[str]
    properties: dict = Field(default_factory=dict)

    @property
    def as_node(self) -> EngineNode:
        return EngineNode(
            id=self.id,
            kinds=list(self.kinds),
            properties=dict(self.properties),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()


@app.asset(
    description=(
        "Precomputed OpenGraph edge produced by the awshound engine during "
        "preprocessing. Endpoints reference node ids (colon-encoded ARNs) "
        "and properties carry traversability/condition metadata."
    ),
)
class GraphEdge(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    kind: str
    start: dict
    end: dict
    properties: dict = Field(default_factory=dict)

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield Edge(
            kind=self.kind,
            start=EdgePath(
                match_by=self.start.get("match_by", "id"),
                value=self.start["value"],
            ),
            end=EdgePath(
                match_by=self.end.get("match_by", "id"),
                value=self.end["value"],
            ),
            properties=self.properties,
        )
