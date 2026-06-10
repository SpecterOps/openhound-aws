"""PipelineRunner: phase orchestrator + workdir + state.json.

The runner owns the working directory, mirrors phase / per-account
progress into a :class:`PipelineState` document on disk, and decides
what work can be skipped when an interrupted run is restarted against
the same workdir.

The runner does **not** know about specific collectors, node parsers or
edge processors — it surfaces a small "did we already do this?" API to
both :class:`~awshound.runtime.builder.GraphBuilder` (which consults it
inside its per-account worker loop) and the collection driver in
:mod:`awshound.cli` (which consults it before re-fetching live AWS data).
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from threading import RLock
from typing import TYPE_CHECKING

from awshound.runtime.pipeline.state import (
    PHASE_COLLECTION,
    PHASE_GRAPH_QUERYING_EDGES,
    PHASE_META_CONSOLIDATION,
    PHASE_NODES,
    PHASE_STANDARD_EDGES,
    PHASE_WRAP,
    PipelineState,
    StateSchemaMismatch,
)

if TYPE_CHECKING:
    from awshound.core.storage.store import Store

logger = logging.getLogger(__name__)

_STATE_FILENAME = "state.json"
_DUCKDB_FILENAME = "awshound.duckdb"
_NODES_DIRNAME = "nodes"
_EDGES_DIRNAME = "edges"

# Per-phase shard-naming and state-field mapping. Lets ``needs_account_phase``
# / ``mark_account_phase_done`` stay phase-agnostic.
_ACCOUNT_PHASE_INFO: dict[str, dict[str, str]] = {
    PHASE_NODES: {
        "field": "nodes_done",
        "dirname": _NODES_DIRNAME,
        "suffix": ".ndjson",
    },
    PHASE_STANDARD_EDGES: {
        "field": "standard_done",
        "dirname": _EDGES_DIRNAME,
        "suffix": ".standard.ndjson",
    },
    PHASE_GRAPH_QUERYING_EDGES: {
        "field": "querying_done",
        "dirname": _EDGES_DIRNAME,
        "suffix": ".querying.ndjson",
    },
}


class PipelineRunner:
    """Coordinator for a single AWSHound build's resumable workdir.

    The runner is cheap to instantiate; opening it against an existing
    workdir auto-loads ``state.json`` (or starts fresh on missing /
    unreadable). Successful runs that didn't request ``--keep-workdir``
    delete the workdir via :meth:`cleanup`; cleaning a workdir the user
    asked to keep is a no-op.
    """

    def __init__(self, *, workdir: Path, keep_workdir: bool = False) -> None:
        """Construct the runner against *workdir*.

        Args:
            workdir: Persistent directory for state + shards + DuckDB.
                Created (parents included) if it doesn't exist.
            keep_workdir: When True, :meth:`cleanup` is a no-op even on
                success. Defaults to False — typical "temp-dir-style"
                lifecycle, but the directory location is caller-owned.
        """
        self._workdir = Path(workdir)
        self._workdir.mkdir(parents=True, exist_ok=True)
        (self._workdir / _NODES_DIRNAME).mkdir(parents=True, exist_ok=True)
        (self._workdir / _EDGES_DIRNAME).mkdir(parents=True, exist_ok=True)
        self._keep_workdir = keep_workdir
        self._state_path = self._workdir / _STATE_FILENAME
        self._lock = RLock()
        self._state = self._load_or_init_state()

    # ------------------------------------------------------------------ #
    # Lifecycle / state IO
    # ------------------------------------------------------------------ #

    def _load_or_init_state(self) -> PipelineState:
        """Read ``state.json`` if present, otherwise return a fresh state.

        A :class:`StateSchemaMismatch` is propagated — the caller (CLI)
        is expected to abort the run with a clear message rather than
        silently clobber an older state document.
        """
        if not self._state_path.is_file():
            return PipelineState()
        try:
            state = PipelineState.load(self._state_path)
        except StateSchemaMismatch:
            raise
        except (OSError, ValueError) as exc:
            logger.warning(
                "state.json at %s could not be read (%s); starting fresh",
                self._state_path,
                exc,
            )
            return PipelineState()
        logger.info(
            "Resuming from %s (state.json schema=%d, phases_complete=%s)",
            self._workdir,
            state.schema_version,
            state.phases_complete or "[]",
        )
        return state

    @property
    def state(self) -> PipelineState:
        """The current in-memory state. Mutations should go through the runner."""
        return self._state

    @property
    def workdir(self) -> Path:
        """The directory holding state.json, the DuckDB file, and NDJSON shards."""
        return self._workdir

    @property
    def keep_workdir(self) -> bool:
        """Whether :meth:`cleanup` is a no-op (user requested persistence)."""
        return self._keep_workdir

    @property
    def duckdb_path(self) -> Path:
        """Filesystem path for the DuckDB store the runner manages."""
        return self._workdir / _DUCKDB_FILENAME

    def open_store(self) -> Store:
        """Open (or re-open) the runner's DuckDB-backed :class:`Store`.

        Convenience helper for callers that want a store rooted in the
        workdir without manually composing the path.
        """
        from awshound.core.storage import open_store

        return open_store(self.duckdb_path)

    def _persist(self) -> None:
        """Atomically write the current state document to disk."""
        with self._lock:
            self._state.write(self._state_path)

    def cleanup(self) -> None:
        """Remove the workdir unless the caller asked to keep it.

        Safe to call multiple times; missing directories are tolerated.
        """
        if self._keep_workdir:
            return
        if self._workdir.exists():
            shutil.rmtree(self._workdir, ignore_errors=True)

    # ------------------------------------------------------------------ #
    # Collection phase: keyed off DuckDB's collection_status table.
    # ------------------------------------------------------------------ #

    def needs_collection(self, store: Store, account_id: str, service: str) -> bool:
        """Return True if *(account_id, service)* still needs to be collected.

        The authoritative source is :class:`Store`'s ``collection_status``
        table — :meth:`Store.ingest_*` stamps the row on every successful
        ingest, so a resume "just works" without a state-file mirror for
        collection. ``state.json`` only tracks whether the runner has
        entered phase 0 at all (via :meth:`mark_phase_complete`).
        """
        row = store.connection.execute(
            "SELECT 1 FROM collection_status WHERE account_id = ? AND service = ? LIMIT 1",
            [account_id, service],
        ).fetchone()
        return row is None

    def mark_collection_done(self, account_id: str, service: str) -> None:
        """Hook for callers that want a logging breadcrumb post-collection.

        The DuckDB row is written by :meth:`Store.ingest_*`; this method
        exists so the collection driver can record it at the runner layer
        too (currently log-only).
        """
        logger.debug("Collection complete: account=%s service=%s", account_id, service)

    # ------------------------------------------------------------------ #
    # Per-account phases: nodes / standard_edges / graph_querying_edges.
    # ------------------------------------------------------------------ #

    def _shard_path(self, phase: str, account_id: str) -> Path:
        info = _ACCOUNT_PHASE_INFO[phase]
        return self._workdir / info["dirname"] / f"{account_id}{info['suffix']}"

    def _done_list(self, phase: str) -> list[str]:
        info = _ACCOUNT_PHASE_INFO[phase]
        return getattr(self._state, info["field"])  # type: ignore[no-any-return]

    def _in_progress_field(self, phase: str) -> str | None:
        if phase == PHASE_STANDARD_EDGES:
            return "standard_in_progress"
        if phase == PHASE_GRAPH_QUERYING_EDGES:
            return "querying_in_progress"
        return None

    def needs_account_phase(self, phase: str, account_id: str) -> bool:
        """Return True if *(phase, account_id)* should be (re-)executed.

        Truth table:

        ============================  =============  ===================  =====================
        Shard file present?           Account in     Action               Side-effect
                                      ``_done``?
        ============================  =============  ===================  =====================
        yes                            yes           skip                  none
        yes                            no            delete partial shard  re-run
        no                             yes           re-run                drop from ``_done``
        no                             no            run                   (none)
        ============================  =============  ===================  =====================

        The "shard present but no _done entry" case treats the shard as
        a partial write from a crashed worker and reclaims it.
        """
        if phase not in _ACCOUNT_PHASE_INFO:
            raise ValueError(f"Unknown per-account phase: {phase}")
        with self._lock:
            shard = self._shard_path(phase, account_id)
            done_list = self._done_list(phase)
            shard_exists = shard.is_file()
            in_done = account_id in done_list

            if shard_exists and in_done:
                return False
            if shard_exists and not in_done:
                logger.info(
                    "Discarding partial %s shard for account %s (no checkpoint)",
                    phase,
                    account_id,
                )
                shard.unlink(missing_ok=True)
                return True
            if not shard_exists and in_done:
                logger.info(
                    "Shard for %s/%s missing despite checkpoint; rerunning account",
                    phase,
                    account_id,
                )
                done_list.remove(account_id)
                self._persist()
                return True
            return True

    def mark_account_phase_done(self, phase: str, account_id: str) -> None:
        """Record successful completion of *(phase, account_id)*."""
        if phase not in _ACCOUNT_PHASE_INFO:
            raise ValueError(f"Unknown per-account phase: {phase}")
        with self._lock:
            done_list = self._done_list(phase)
            if account_id not in done_list:
                done_list.append(account_id)
            in_progress_field = self._in_progress_field(phase)
            if (
                in_progress_field is not None
                and getattr(self._state, in_progress_field) == account_id
            ):
                setattr(self._state, in_progress_field, None)
            self._persist()

    def mark_account_phase_in_progress(self, phase: str, account_id: str) -> None:
        """Optional hint for observability; only meaningful for serial runs."""
        field = self._in_progress_field(phase)
        if field is None:
            return
        with self._lock:
            setattr(self._state, field, account_id)
            self._persist()

    # ------------------------------------------------------------------ #
    # Top-level phases.
    # ------------------------------------------------------------------ #

    def enter_phase(self, phase: str) -> None:
        """Mark *phase* as the in-flight phase for log + state purposes."""
        with self._lock:
            self._state.phase = phase
            self._persist()

    def mark_phase_complete(self, phase: str) -> None:
        """Record that *phase* is done. Subsequent runs skip it wholesale."""
        with self._lock:
            if phase not in self._state.phases_complete:
                self._state.phases_complete.append(phase)
            if self._state.phase == phase:
                self._state.phase = None
            if phase == PHASE_META_CONSOLIDATION:
                self._state.consolidation_complete = True
            if phase == PHASE_WRAP:
                self._state.wrap_complete = True
            self._persist()

    def phase_complete(self, phase: str) -> bool:
        """Return True if *phase* has been marked complete by a prior run."""
        with self._lock:
            if phase == PHASE_META_CONSOLIDATION:
                return self._state.consolidation_complete or phase in self._state.phases_complete
            if phase == PHASE_WRAP:
                return self._state.wrap_complete or phase in self._state.phases_complete
            return phase in self._state.phases_complete

    # ------------------------------------------------------------------ #
    # Bulk helpers used by the builder.
    # ------------------------------------------------------------------ #

    def pending_accounts(self, phase: str, account_ids: list[str]) -> list[str]:
        """Filter *account_ids* down to those that still need *phase* run.

        Walks the list deterministically (preserving caller order). Used
        by the builder to decide which workers to launch.
        """
        return [aid for aid in account_ids if self.needs_account_phase(phase, aid)]

    # ------------------------------------------------------------------ #
    # (kind, account_id) tuple tracking.
    #
    # Finer-grained resume signal that lets a partially-failed wave pick
    # up where it left off. The per-phase markers and per-(phase, account)
    # lists keep working unchanged — this is purely additive.
    # ------------------------------------------------------------------ #

    def mark_kind_account_done(self, kind: str, account_id: str) -> None:
        """Record that processor emitting *kind* finished for *account_id*.

        Idempotent: repeated calls do not duplicate the entry.
        """
        with self._lock:
            pair = [kind, account_id]
            for existing in self._state.kind_account_completed:
                if existing == pair:
                    return
            self._state.kind_account_completed.append(pair)
            self._persist()

    def kind_account_complete(self, kind: str, account_id: str) -> bool:
        """Return True if ``(kind, account_id)`` is in the completed set."""
        with self._lock:
            return [kind, account_id] in self._state.kind_account_completed

    def pending_kind_accounts(
        self,
        wanted: list[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        """Filter *wanted* down to the tuples that still need to run.

        Used by the wave scheduler to compute exactly the (processor,
        account) cells to dispatch when re-entering a partial wave.
        """
        with self._lock:
            completed = {tuple(p) for p in self._state.kind_account_completed}
        return [pair for pair in wanted if pair not in completed]


__all__ = [
    "PHASE_COLLECTION",
    "PHASE_GRAPH_QUERYING_EDGES",
    "PHASE_META_CONSOLIDATION",
    "PHASE_NODES",
    "PHASE_STANDARD_EDGES",
    "PHASE_WRAP",
    "PipelineRunner",
]
