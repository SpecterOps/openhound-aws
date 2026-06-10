"""Pipeline orchestration: phase IDs, runner, and state persistence.

:class:`PipelineRunner` owns the workdir, the DuckDB file, and the
``state.json`` checkpoint document. The phase IDs are stable identifiers
shared between :mod:`awshound.cli` and :mod:`awshound.runtime.builder`.
"""

from __future__ import annotations

from awshound.runtime.pipeline.runner import PipelineRunner
from awshound.runtime.pipeline.state import (
    ALL_PHASES,
    PHASE_COLLECTION,
    PHASE_GRAPH_QUERYING_EDGES,
    PHASE_META_CONSOLIDATION,
    PHASE_NODES,
    PHASE_STANDARD_EDGES,
    PHASE_WRAP,
    SCHEMA_VERSION,
    PipelineState,
    StateSchemaMismatch,
)

__all__ = [
    "ALL_PHASES",
    "PHASE_COLLECTION",
    "PHASE_GRAPH_QUERYING_EDGES",
    "PHASE_META_CONSOLIDATION",
    "PHASE_NODES",
    "PHASE_STANDARD_EDGES",
    "PHASE_WRAP",
    "SCHEMA_VERSION",
    "PipelineRunner",
    "PipelineState",
    "StateSchemaMismatch",
]
