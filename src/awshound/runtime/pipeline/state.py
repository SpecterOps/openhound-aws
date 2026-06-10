"""Pipeline state persistence (state.json).

The long-running pipeline writes a small JSON file at
``{workdir}/state.json`` after every phase transition (and after every
account that completes inside the per-account phases). The file is
written atomically — to a sibling ``state.json.tmp``, ``fsync``ed, then
renamed over the target — so a crash never leaves a torn document on
disk.

The schema is intentionally flat and human-readable. A bumped
``schema_version`` triggers a clean refusal rather than a silent migration;
state files are an implementation detail of a single run and need not be
forward-compatible across versions.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

# Phase ID constants.
PHASE_COLLECTION = "collection"
PHASE_NODES = "nodes"
PHASE_STANDARD_EDGES = "standard_edges"
PHASE_GRAPH_QUERYING_EDGES = "graph_querying_edges"
PHASE_META_CONSOLIDATION = "meta_consolidation"
PHASE_WRAP = "wrap"

ALL_PHASES: tuple[str, ...] = (
    PHASE_COLLECTION,
    PHASE_NODES,
    PHASE_STANDARD_EDGES,
    PHASE_GRAPH_QUERYING_EDGES,
    PHASE_META_CONSOLIDATION,
    PHASE_WRAP,
)

SCHEMA_VERSION = 1


class StateSchemaMismatch(RuntimeError):
    """Raised when ``state.json`` declares a schema this build can't read."""


@dataclass
class PipelineState:
    """Persistent run state for a single AWSHound invocation.

    Fields:
        schema_version: Format version of this document; mismatch raises
            :class:`StateSchemaMismatch` on load.
        phase: ID of the phase currently in flight, or ``None`` between
            phases / before the first phase starts.
        phases_complete: Phase IDs whose work is fully done. Resume skips
            anything in this list.
        nodes_done: Account IDs whose ``nodes/{account}.ndjson`` shard is
            complete.
        standard_done: Account IDs whose ``edges/{account}.standard.ndjson``
            shard is complete.
        standard_in_progress: Account ID of the standard-edges worker that
            crashed last (informational; the runner re-runs it on resume).
        querying_done: Account IDs whose graph-querying edges have been
            written.
        querying_in_progress: As ``standard_in_progress`` but for phase 4.
        consolidation_complete: True once meta-edge consolidation has
            written its final artifact.
        wrap_complete: True once ``output.json`` has been written.
    """

    schema_version: int = SCHEMA_VERSION
    phase: str | None = None
    phases_complete: list[str] = field(default_factory=list)
    nodes_done: list[str] = field(default_factory=list)
    standard_done: list[str] = field(default_factory=list)
    standard_in_progress: str | None = None
    querying_done: list[str] = field(default_factory=list)
    querying_in_progress: str | None = None
    consolidation_complete: bool = False
    wrap_complete: bool = False
    # Finer-grained resume signal. Each entry is a two-element
    # ``[kind, account_id]`` list (lists, not tuples, so JSON round-trips
    # cleanly). When present, the wave runner can pick up a partially-
    # failed wave by skipping tuples already in this set rather than
    # re-running every (processor, account) combo for the phase.
    kind_account_completed: list[list[str]] = field(default_factory=list)

    # ------------------------------------------------------------------ #
    # IO
    # ------------------------------------------------------------------ #

    @classmethod
    def load(cls, path: Path) -> PipelineState:
        """Read *path* and return a :class:`PipelineState`.

        Raises:
            FileNotFoundError: If the file does not exist (callers should
                catch and fall back to a fresh state).
            StateSchemaMismatch: If the document's ``schema_version`` is
                not :data:`SCHEMA_VERSION`.
            ValueError: If the document is malformed JSON or missing
                required fields.
        """
        with path.open("r", encoding="utf-8") as f:
            raw = json.load(f)

        if not isinstance(raw, dict):
            raise ValueError(f"state.json must be a JSON object, got {type(raw).__name__}")

        version = raw.get("schema_version")
        if version != SCHEMA_VERSION:
            raise StateSchemaMismatch(
                f"state.json schema_version={version!r} is not supported "
                f"(this build expects {SCHEMA_VERSION})"
            )

        # Tolerate unknown fields (forward-compat for additive changes), but
        # only pull through fields we know about.
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        kwargs = {k: v for k, v in raw.items() if k in known}
        return cls(**kwargs)

    def write(self, path: Path) -> None:
        """Serialise this state to *path* atomically.

        Writes to a sibling ``.tmp`` file, ``fsync``s its bytes, then
        renames over *path*. On POSIX the rename is atomic; on a crash
        either the old or new document survives intact — never a torn
        one.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        payload = json.dumps(asdict(self), indent=2, sort_keys=True)
        # Write to the temp file and fsync its contents.
        with tmp.open("w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                # Some filesystems (e.g. tmpfs in CI containers) don't
                # support fsync; the atomic rename below is still our
                # primary safety guarantee.
                logger.debug("fsync not supported for %s; skipping", tmp)
        os.replace(tmp, path)


__all__ = [
    "ALL_PHASES",
    "PHASE_COLLECTION",
    "PHASE_GRAPH_QUERYING_EDGES",
    "PHASE_META_CONSOLIDATION",
    "PHASE_NODES",
    "PHASE_STANDARD_EDGES",
    "PHASE_WRAP",
    "SCHEMA_VERSION",
    "PipelineState",
    "StateSchemaMismatch",
]
