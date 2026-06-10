"""GraphBuilder: orchestrates node parsers and edge processors into an OpenGraph.

Every back-half phase reads from / writes to NDJSON shards on disk, and
the in-memory ``OpenGraph`` is only used for non-resumable callers
(``runner is None``).

Per-account workers own one account end-to-end for the node-parsing,
wave-0 edge, and wave-1+ edge passes. Each worker writes shards under
``nodes/{account}.ndjson``, ``edges/{account}.standard.ndjson``, and
``edges/{account}.querying.ndjson`` (wave 1) /
``edges/{account}.wave{N}.ndjson`` (wave 2+) respectively, and flushes
that account's permissions cache between phases. The cumulative edge
set that wave-1+ processors read is bulk-loaded once by the parent into
``{workdir}/edges.duckdb`` and queried read-only by each worker via
:class:`~awshound.core.graph.edges.edge_view.DuckDBEdgeView` — never
materialised as a per-worker in-memory dict. The final ``export()``
likewise streams ``nodes/*.ndjson`` plus ``edges.consolidated.ndjson``
directly into the streaming writer.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import multiprocessing
import os
import signal
import sys
import tempfile
import threading
import time
import traceback
from collections import defaultdict
from collections.abc import Iterable, Iterator
from concurrent.futures import (
    BrokenExecutor,
    ProcessPoolExecutor,
    as_completed,
)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import duckdb
from tqdm.auto import tqdm
from tqdm.contrib.logging import logging_redirect_tqdm

from awshound.core.evaluation.lambda_resource_policy_evaluator import LambdaResourcePolicyEvaluator
from awshound.core.evaluation.policy_evaluator import PolicyEvaluator
from awshound.core.evaluation.s3_policy_evaluator import S3BucketConfig, S3PolicyEvaluator
from awshound.core.graph.edges import ALL_EDGE_PROCESSORS
from awshound.core.graph.memory_graph import MemoryGraph
from awshound.core.graph.nodes import ALL_NODE_PARSERS
from awshound.core.graph.types import Edge, Node
from awshound.core.models.account_data import AccountDataStore
from awshound.core.models.types import EdgeKind
from awshound.runtime._scratch_edges import (
    _EDGE_TABLE_DDL,
    _EDGE_TABLE_INDEXES,  # noqa: F401  (used by export_from_unified_table)
    EDGE_SCRATCH_FILENAME,
    append_shards_to_edge_db,
    apply_wave_suppression,
)
from awshound.runtime._scratch_edges import (
    build_scratch_edge_db as _build_scratch_edge_db,  # noqa: F401  (kept name)
)
from awshound.runtime.dag import compute_waves, format_dag_summary
from awshound.runtime.id_encoding import (
    encode_edge_dict,
    encode_edge_line,
    encode_node_dict,
    encode_node_line,
)
from awshound.runtime.metrics import NoopMetrics, PipelineMetrics
from awshound.runtime.pipeline import (
    PHASE_GRAPH_QUERYING_EDGES,
    PHASE_META_CONSOLIDATION,
    PHASE_NODES,
    PHASE_STANDARD_EDGES,
    PHASE_WRAP,
    PipelineRunner,
)
from awshound.runtime.streaming import stream_graph_to_file

logger = logging.getLogger(__name__)

_DEFAULT_MAX_WORKERS = min(os.cpu_count() or 4, 8)


@dataclass(frozen=True)
class WorkerResult:
    """Picklable result returned by ``_account_worker_entry``.

    The parent merges these into its global metrics and uses
    ``phases_completed`` to drive ``runner.mark_account_phase_done(...)``
    calls — workers never touch ``state.json`` directly.
    """

    account_id: str
    status: str  # "ok" | "failed"
    phases_completed: tuple[str, ...]
    parser_timings: dict[str, float] = field(default_factory=dict)
    proc_timings: dict[str, float] = field(default_factory=dict)
    error_repr: str | None = None


def _atomic_write_ndjson(path: Path, items: Iterable[Any]) -> int:
    """Write JSON-serialisable items as NDJSON to *path* atomically.

    Writes to a ``.tmp`` sibling, fsyncs, then ``os.replace``-es into
    place. The consolidator and rehydration paths therefore never observe
    a partially-written shard, even if the worker process is killed
    mid-write. Each item must expose ``.to_dict()`` returning a dict.

    Returns the number of lines written.
    """
    tmp = path.with_suffix(path.suffix + ".tmp")
    count = 0
    with tmp.open("w") as f:
        for item in items:
            f.write(json.dumps(item.to_dict()) + "\n")
            count += 1
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return count


# Scratch DB filename used by wave 1+ for cross-account edge queries.
# Implementation lives in :mod:`awshound.runtime._scratch_edges`.
_EDGE_SCRATCH_FILENAME = EDGE_SCRATCH_FILENAME



def export_from_unified_table(
    db_path: Path,
    output_path: Path,
    *,
    edge_kinds: set[Any] | None = None,
) -> None:
    """Run every registered processor with non-empty ``suppresses`` then stream.

    Composite path used by tests and the no-wave-runner fallback in
    :meth:`GraphBuilder._write_consolidated_ndjson`. Walks
    :data:`ALL_EDGE_PROCESSORS` for any processor with a non-empty
    ``suppresses`` set (these are the meta-edge processors — but the
    selector is the declaration, not the package they live in), runs
    each per-account, applies framework suppression, and streams the
    final table.

    In production builds the wave runner already does this work as part
    of regular wave dispatch, so this function is only invoked when
    waves were skipped (``edge_kinds`` filter excludes everything, etc.).
    """
    from awshound.core.graph.edges.edge_view import DuckDBEdgeView

    output_path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path), read_only=False)
    try:
        con.execute(_EDGE_TABLE_DDL)

        account_ids = [
            row[0] for row in
            con.execute("SELECT DISTINCT account_id FROM edge").fetchall()
            if row[0]
        ]

        # The "meta-edge" specialness is gone — we identify the
        # right processors by their ``suppresses`` declaration. Any
        # registered processor with that set tells us "given my
        # constituents in the table, replace them with my edge". The
        # wave runner uses the same criterion.
        suppressor_procs = [
            cls() for cls in ALL_EDGE_PROCESSORS if cls().suppresses
        ]
        for proc in suppressor_procs:
            view = DuckDBEdgeView(con, allowed_kinds=proc.consumes)
            for account_id in account_ids:
                emitted = proc.process(
                    store=None, account_id=account_id, edges=view,
                )
                if not emitted:
                    continue
                con.executemany(
                    "INSERT INTO edge "
                    "(start_node, end_node, kind, account_id, is_traversable, properties) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            e.get_start_node(),
                            e.get_end_node(),
                            e.get_kind(),
                            account_id,
                            bool(e.properties.get_property("is_traversable")),
                            _properties_to_json(e),
                        )
                        for e in emitted
                    ],
                )
            kinds_list = list(proc.suppresses)
            con.execute(
                """
                DELETE FROM edge
                WHERE kind = ANY($1)
                  AND (start_node, end_node) IN (
                      SELECT start_node, end_node FROM edge WHERE kind = $2
                  )
                """,
                [kinds_list, proc.edge_kind],
            )

        _stream_table_to_ndjson(con, output_path, edge_kinds)
    finally:
        con.close()


def stream_unified_table_to_ndjson(
    db_path: Path,
    output_path: Path,
    *,
    edge_kinds: set[Any] | None = None,
) -> None:
    """Pure ``SELECT * FROM edge → NDJSON`` for the unified DB.

    Used by the runner-mode export path after the wave runner has
    already emitted meta edges and applied suppression — no further
    mutation needed, just stream what's there.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path), read_only=True)
    try:
        _stream_table_to_ndjson(con, output_path, edge_kinds)
    finally:
        con.close()


def _stream_table_to_ndjson(
    con: duckdb.DuckDBPyConnection,
    output_path: Path,
    edge_kinds: set[Any] | None,
) -> None:
    """Shared SELECT-from-edge → NDJSON writer used by every export path.

    Dedupes on ``(start_node, end_node, kind)`` — the legacy in-memory
    ``MemoryGraph.add_edge`` rejected duplicate keys silently, which
    masked cases where two processors emit the same logical edge (e.g.
    SSM-association attack paths firing twice for the same principal
    via different policy statements). Now that every export path
    streams from this NDJSON, dedup happens once at write time so
    runner-path and legacy-path exports agree.

    Performance: ``properties`` comes back from DuckDB as a VARCHAR
    holding a valid JSON object literal. We splice it verbatim into the
    output line instead of round-tripping through ``json.loads`` +
    ``json.dumps``. At multi-million-edge scale this is the single
    biggest exporter win — the decode + re-encode of a typical PassRole
    properties blob is 100+ µs per row and dominates this phase.
    """
    if edge_kinds is None:
        cursor = con.execute(
            "SELECT start_node, end_node, kind, "
            "CAST(ANY_VALUE(properties) AS VARCHAR) "
            "FROM edge GROUP BY start_node, end_node, kind"
        )
    else:
        cursor = con.execute(
            "SELECT start_node, end_node, kind, "
            "CAST(ANY_VALUE(properties) AS VARCHAR) "
            "FROM edge WHERE kind = ANY($1) "
            "GROUP BY start_node, end_node, kind",
            [list(edge_kinds)],
        )

    tmp_out = output_path.with_suffix(output_path.suffix + ".tmp")
    with tmp_out.open("w") as f:
        while True:
            rows = cursor.fetchmany(10_000)
            if not rows:
                break
            for start, end, kind, props_str in rows:
                # Hand-assemble the line. ``kind``/``start``/``end`` are
                # short VARCHARs that may contain quotes or backslashes,
                # so they still need ``json.dumps`` to escape correctly;
                # ``props_str`` is already a JSON object literal from
                # DuckDB's JSON column, so it splices in verbatim.
                #
                # ``match_by`` is required by ``Edge.from_dict`` — the
                # legacy writer used to drop it and the consolidated
                # rows then silently disappeared on rehydration.
                parts = [
                    '{"kind":', json.dumps(kind),
                    ',"start":{"value":', json.dumps(start),
                    ',"match_by":"id"},"end":{"value":', json.dumps(end),
                    ',"match_by":"id"}',
                ]
                if props_str and props_str != "null":
                    parts.append(',"properties":')
                    parts.append(props_str)
                parts.append("}\n")
                f.write("".join(parts))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_out, output_path)


def _properties_to_json(edge: Edge) -> str:
    """Serialise an Edge's Properties to the JSON shape expected by the
    ``edge.properties`` column. Returns ``""`` for an empty/missing
    properties block to match the bulk-load path's storage convention."""
    if edge.properties is None:
        return ""
    try:
        as_dict = edge.properties.to_dict()
    except AttributeError:
        return ""
    if not as_dict:
        return ""
    return json.dumps(as_dict)


def _account_worker_entry(
    *,
    account_id: str,
    db_path: Path,
    workdir: Path,
    edge_kinds: frozenset[EdgeKind] | None = None,
) -> WorkerResult:
    """``ProcessPoolExecutor``-callable entry that runs nodes + standard
    edges for one account against a read-only DuckDB connection.

    The function is intentionally module-level and self-contained: it
    opens its own store, builds its own evaluators and cross-account
    contexts, writes its shards atomically, and returns a small picklable
    :class:`WorkerResult`. Workers do not share state with the parent or
    other workers — the DuckDB file (read-only) and the on-disk shard
    layout are the only points of contact.
    """
    from awshound.core.storage import open_store

    parser_timings: dict[str, float] = {}
    proc_timings: dict[str, float] = {}
    phases: list[str] = []
    ro_store = None
    try:
        ro_store = open_store(db_path, read_only=True)
        ads = AccountDataStore(store=ro_store)
        policy_evaluator = PolicyEvaluator(ads)

        # Use a transient GraphBuilder for its node-parser / edge-processor
        # registries and the cross-account context builders. The builder
        # holds a reference to *this worker's* store + evaluator, so the
        # contexts wrap the worker's iam_evaluator (not the parent's).
        builder = GraphBuilder(ads)
        builder._policy_evaluator = policy_evaluator
        builder.register_defaults()

        s3_context = builder._build_s3_context()
        lambda_context = builder._build_lambda_context()

        nodes_dir = workdir / "nodes"
        edges_dir = workdir / "edges"
        nodes_dir.mkdir(parents=True, exist_ok=True)
        edges_dir.mkdir(parents=True, exist_ok=True)

        # Phase 1: nodes
        all_nodes: list[Any] = []
        for parser in builder._node_parsers:
            t0 = time.monotonic()
            nodes = parser.parse(ads, account_id) or []
            parser_timings[parser.__class__.__name__] = time.monotonic() - t0
            all_nodes.extend(nodes)
        _atomic_write_ndjson(nodes_dir / f"{account_id}.ndjson", all_nodes)
        phases.append("nodes")

        # Warm permissions for this account's principals (serial — the
        # worker is single-threaded; process-level parallelism happens
        # one level up). Empty/failed principals are logged and skipped.
        principal_arns = list(ads.iter_user_arns(account_id))
        principal_arns.extend(ads.iter_role_arns(account_id))
        for arn in principal_arns:
            if ads.is_principal_warmed(arn):
                continue
            try:
                ads.get_permissions(arn)
            except Exception as exc:
                logger.warning("  [%s] warm failed for %s: %s", account_id, arn, exc)

        # Phase 2a: wave-0 edges (processors with empty ``consumes``).
        # The wave runner places every existing processor that doesn't
        # depend on prior-wave edges here, so this matches the legacy
        # "standard edges" set behavior-for-behavior.
        from awshound.runtime.dag import compute_waves

        waves = compute_waves(builder._edge_processors)
        wave0_procs = waves[0] if waves else []
        active_std_procs = [
            p for p in wave0_procs
            if edge_kinds is None or (p.edge_kinds & edge_kinds)
        ]

        all_edges: list[Any] = []
        for proc in active_std_procs:
            t0 = time.monotonic()
            try:
                edges = proc.process(
                    ads,
                    account_id,
                    policy_evaluator=policy_evaluator,
                    graph=None,
                    **s3_context,
                    **lambda_context,
                )
            except NotImplementedError:
                proc_timings[proc.__class__.__name__] = time.monotonic() - t0
                continue
            edges = list(edges or [])
            if edge_kinds is not None:
                edges = [e for e in edges if e.get_kind() in edge_kinds]
            proc_timings[proc.__class__.__name__] = time.monotonic() - t0
            all_edges.extend(edges)
        _atomic_write_ndjson(edges_dir / f"{account_id}.standard.ndjson", all_edges)
        phases.append("standard_edges")

        return WorkerResult(
            account_id=account_id,
            status="ok",
            phases_completed=tuple(phases),
            parser_timings=parser_timings,
            proc_timings=proc_timings,
            error_repr=None,
        )
    except Exception:
        return WorkerResult(
            account_id=account_id,
            status="failed",
            phases_completed=tuple(phases),
            parser_timings=parser_timings,
            proc_timings=proc_timings,
            error_repr=traceback.format_exc(),
        )
    finally:
        if ro_store is not None:
            try:
                ro_store.close()
            except Exception:
                pass


def _account_wave_worker_entry(
    *,
    account_id: str,
    db_path: Path,
    workdir: Path,
    scratch_db_path: Path,
    wave_idx: int,
    processor_class_names: tuple[str, ...],
    edge_kinds: frozenset[EdgeKind] | None = None,
    shard_suffix: str = ".querying.ndjson",
    phase_name: str = "graph_querying_edges",
) -> WorkerResult:
    """``ProcessPoolExecutor``-callable entry for a non-zero edge wave.

    Opens the parent-loaded scratch edge DuckDB read-only, runs every
    registered processor whose class name appears in
    *processor_class_names* against this account with a per-processor
    :class:`DuckDBEdgeView` (kind-restricted to that processor's
    ``consumes``), and writes a single
    ``edges/{account}{shard_suffix}`` shard atomically.

    Same self-contained shape as :func:`_account_worker_entry`: receives
    only picklable arguments and returns a small :class:`WorkerResult`.
    """
    from awshound.core.graph.edges.edge_view import DuckDBEdgeView
    from awshound.core.storage import open_store

    parser_timings: dict[str, float] = {}
    proc_timings: dict[str, float] = {}
    phases: list[str] = []
    ro_store = None
    scratch_con: duckdb.DuckDBPyConnection | None = None
    try:
        ro_store = open_store(db_path, read_only=True)
        ads = AccountDataStore(store=ro_store)
        policy_evaluator = PolicyEvaluator(ads)

        builder = GraphBuilder(ads)
        builder._policy_evaluator = policy_evaluator
        builder.register_defaults()

        s3_context = builder._build_s3_context()
        lambda_context = builder._build_lambda_context()

        # Open the parent-loaded scratch edge DB read-only. Each worker
        # keeps its own connection so DuckDB's per-connection caches
        # don't cross workers; the underlying file is shared via the OS
        # page cache, so peak RAM stays roughly flat in worker count.
        scratch_con = duckdb.connect(str(scratch_db_path), read_only=True)

        wanted_names = set(processor_class_names)
        wave_processors = [
            p for p in builder._edge_processors if type(p).__name__ in wanted_names
        ]
        active_procs = [
            p for p in wave_processors
            if edge_kinds is None or (p.edge_kinds & edge_kinds)
        ]

        all_edges: list[Any] = []
        for proc in active_procs:
            t0 = time.monotonic()
            view = DuckDBEdgeView(
                scratch_con, allowed_kinds=proc.consumes,
            )
            try:
                edges = proc.process(
                    ads,
                    account_id,
                    policy_evaluator=policy_evaluator,
                    edges=view,
                    **s3_context,
                    **lambda_context,
                )
            except NotImplementedError:
                proc_timings[proc.__class__.__name__] = time.monotonic() - t0
                continue
            edges = list(edges or [])
            if edge_kinds is not None:
                edges = [e for e in edges if e.get_kind() in edge_kinds]
            proc_timings[proc.__class__.__name__] = time.monotonic() - t0
            all_edges.extend(edges)

        edges_dir = workdir / "edges"
        edges_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_ndjson(
            edges_dir / f"{account_id}{shard_suffix}", all_edges
        )
        phases.append(phase_name)

        return WorkerResult(
            account_id=account_id,
            status="ok",
            phases_completed=tuple(phases),
            parser_timings=parser_timings,
            proc_timings=proc_timings,
            error_repr=None,
        )
    except Exception:
        return WorkerResult(
            account_id=account_id,
            status="failed",
            phases_completed=tuple(phases),
            parser_timings=parser_timings,
            proc_timings=proc_timings,
            error_repr=traceback.format_exc(),
        )
    finally:
        if scratch_con is not None:
            try:
                scratch_con.close()
            except Exception:
                pass
        if ro_store is not None:
            try:
                ro_store.close()
            except Exception:
                pass


def _worker_init(log_queue: Any, log_level: int) -> None:
    """``ProcessPoolExecutor`` initializer for worker processes.

    Installs:
      * a ``QueueHandler`` on the root logger so every ``logger.info(...)``
        call inside a worker is forwarded to the parent's ``QueueListener``
        (which routes it through the parent's normal handlers — clean
        single-stream output with no interleaved writes).
      * silent ``SIGINT`` / ``SIGTERM`` handlers so Ctrl-C in the parent
        produces clean per-worker shutdowns rather than tracebacks.
    """
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(logging.handlers.QueueHandler(log_queue))
    root.setLevel(log_level)

    def _silent_exit(signum: int, frame: Any) -> None:
        sys.exit(0)

    signal.signal(signal.SIGINT, _silent_exit)
    signal.signal(signal.SIGTERM, _silent_exit)


def _publish_cache_stats(
    store: AccountDataStore,
    metrics: PipelineMetrics | NoopMetrics,
    evaluator: PolicyEvaluator | None = None,
) -> None:
    """Copy cache counters AND byte sizes into *metrics*.

    Run at each per-account boundary so the dumped metrics.json reflects:
      - hit/miss balance (counters)
      - bytes per cache collection (sizes)

    The size data lets you tail metrics.json during a long run and see
    immediately which cache is growing — pinpoints memory leaks/regressions
    without attaching tracemalloc.
    """
    stats = store.get_cache_stats()
    for k, v in stats.items():
        metrics.set(f"permissions_cache_{k}", v)
    sizes = store.get_cache_sizes()
    for k, v in sizes.items():
        metrics.set(f"store_{k}", v)
    if evaluator is not None:
        ev_sizes = evaluator.get_cache_sizes()
        for k, v in ev_sizes.items():
            metrics.set(f"evaluator_{k}", v)


class GraphBuilder:
    """Build a unified OpenGraph from one or more AWS accounts.

    Usage::

        store = AccountDataStore()
        store.add_from_auth_details(gaad_data)

        builder = GraphBuilder(store)
        builder.register_defaults()
        builder.build()
        builder.export(Path("output.json"))
    """

    def __init__(self, store: AccountDataStore) -> None:
        """Initialise with an AccountDataStore.

        Args:
            store: AccountDataStore containing GAAD data for one or more accounts.
        """
        self._store = store
        self._node_parsers: list = []
        self._edge_processors: list = []
        self._graph = MemoryGraph("awshound")
        self._policy_evaluator = PolicyEvaluator(store)
        # Set while a ProcessPoolExecutor fan-out is in progress so the
        # SIGINT handler in ``_build_with_workdir`` can cancel pending
        # futures on the way out.
        self._active_executor: ProcessPoolExecutor | None = None
        # Set by ``build()`` to the workdir that holds this build's shards.
        # Lets ``export()`` stream from disk on the runner=None path instead
        # of reading ``self._graph`` (which would require a full rehydration
        # into memory). When ``build()`` had to allocate a temp dir itself,
        # the ``TemporaryDirectory`` lives on ``_owned_tempdir`` so its
        # lifetime is tied to the builder and survives until ``close()``.
        self._workdir: Path | None = None
        self._owned_tempdir: tempfile.TemporaryDirectory | None = None

    def register_defaults(self) -> None:
        """Load all built-in node parsers and edge processors."""
        self._node_parsers = [cls() for cls in ALL_NODE_PARSERS]
        self._edge_processors = [cls() for cls in ALL_EDGE_PROCESSORS]

    def build(
        self,
        *,
        edge_kinds: set[EdgeKind] | None = None,
        max_workers: int | None = None,
        metrics: PipelineMetrics | NoopMetrics | None = None,
        flush_permissions_cache_per_account: bool = True,
        workdir: Path | None = None,
        runner: PipelineRunner | None = None,
        metrics_dump_path: Path | None = None,
        rehydrate_in_memory: bool = True,
    ) -> None:
        """Build the graph for every registered account.

        Per-account workers run pass 1 (node parsers) and pass 2a (standard
        edge processors) end-to-end for one account each, writing NDJSON
        shards to ``{workdir}/nodes/{account}.ndjson`` and
        ``{workdir}/edges/{account}.standard.ndjson``. When *runner* is
        supplied, a third per-account-worker phase runs the graph-querying
        edge processors against an on-disk-built traversable-edge index
        and writes ``{workdir}/edges/{account}.querying.ndjson`` shards.
        The legacy in-memory back-half (``runner is None``) still
        rehydrates a single ``OpenGraph`` so back-compat tests pass.

        Args:
            edge_kinds: If provided, only run edge processors whose
                ``edge_kind`` is in this set. ``None`` means run all
                registered processors.
            max_workers: Number of parallel per-account workers. Defaults
                to ``min(cpu_count, 8)``. Set to 1 to disable parallelism.
            metrics: Optional metrics collector for timing sub-phases.
            flush_permissions_cache_per_account: When True (default), evict
                each account's per-principal ``_permissions_cache`` and
                expanded SCP entries from the store as soon as the worker
                for that account exits. Bounds peak memory to roughly one
                account's worth of permissions containers per concurrent
                worker.
            workdir: Optional persistent working directory. If ``None``, a
                temporary directory is created for the duration of the
                build and removed when the build completes (success or
                failure). When provided, the caller owns the directory's
                lifecycle and the shards remain on disk after ``build()``
                returns. The CLI surfaces this via ``--workdir``.
            runner: Optional :class:`PipelineRunner` that owns the workdir
                and tracks per-account / per-phase progress in
                ``state.json``. When supplied, the builder consults the
                runner before re-running any account's nodes or edges
                pass and checkpoints completion back to it. When ``None``
                the builder runs the legacy non-resumable path (used by
                existing unit tests).
        """
        if max_workers is None:
            max_workers = _DEFAULT_MAX_WORKERS
        if metrics is None:
            metrics = NoopMetrics()

        if runner is not None:
            # Runner-owned workdir wins; ``workdir`` is ignored if both supplied.
            self._workdir = runner.workdir
            self._build_with_workdir(
                workdir=runner.workdir,
                edge_kinds=edge_kinds,
                max_workers=max_workers,
                metrics=metrics,
                flush_permissions_cache_per_account=flush_permissions_cache_per_account,
                runner=runner,
                metrics_dump_path=metrics_dump_path,
                rehydrate_in_memory=False,
            )
            return

        if workdir is None:
            # Own the tempdir for the lifetime of the builder. ``export()``
            # streams from this directory; cleanup happens in ``close()`` /
            # context-manager exit / TemporaryDirectory's GC finalizer.
            # Previously this was a ``try/finally`` that nuked the workdir
            # before ``export()`` could see it, which forced a full
            # in-memory rehydration of every edge to keep the legacy
            # ``export()`` path working — the OOM source on large account
            # sets.
            self._owned_tempdir = tempfile.TemporaryDirectory(prefix="awshound-build-")
            self._workdir = Path(self._owned_tempdir.name)
        else:
            self._workdir = workdir

        self._build_with_workdir(
            workdir=self._workdir,
            edge_kinds=edge_kinds,
            max_workers=max_workers,
            metrics=metrics,
            flush_permissions_cache_per_account=flush_permissions_cache_per_account,
            runner=None,
            metrics_dump_path=metrics_dump_path,
            rehydrate_in_memory=rehydrate_in_memory,
        )

    # ------------------------------------------------------------------ #
    # Build orchestration                                                 #
    # ------------------------------------------------------------------ #

    def _build_with_workdir(
        self,
        *,
        workdir: Path,
        edge_kinds: set[EdgeKind] | None,
        max_workers: int,
        metrics: PipelineMetrics | NoopMetrics,
        flush_permissions_cache_per_account: bool,
        runner: PipelineRunner | None,
        metrics_dump_path: Path | None = None,
        rehydrate_in_memory: bool = False,
    ) -> None:
        """Run the per-account worker pipeline against ``workdir``.

        When *runner* is supplied, per-account work is skipped for any
        ``(phase, account)`` already checkpointed in ``state.json`` and
        each successful account is marked done on the runner before the
        worker exits. When *runner* is ``None`` the legacy non-resumable
        flow is preserved unchanged.
        """
        nodes_dir = workdir / "nodes"
        edges_dir = workdir / "edges"
        nodes_dir.mkdir(parents=True, exist_ok=True)
        edges_dir.mkdir(parents=True, exist_ok=True)

        # Sweep any stray ``.tmp`` siblings left behind by killed workers
        # from a previous run. They can never be valid shards (consumers
        # glob for ``*.ndjson`` only), so unlink unconditionally.
        for stale in (*nodes_dir.glob("*.tmp"), *edges_dir.glob("*.tmp")):
            try:
                stale.unlink()
            except OSError:
                pass

        # In-memory stores need a file path so workers can open the same
        # database via a separate connection. Spill once into the workdir
        # and rebind ``self._store`` to the file-backed copy.
        self._spill_in_memory_to_workdir(workdir)

        # SIGINT/SIGTERM during a long run: cancel pending work, dump
        # metrics, then hard-exit. Workers receive the same signal via
        # the process group and exit silently (see _worker_init); the
        # parent's job is to stop submitting + drain quickly. Hard-exit
        # via os._exit bypasses the ProcessPoolExecutor's blocking
        # ``shutdown(wait=True)`` in its ``__exit__`` — workers are
        # already dead, the OS reaps them, and the resume signal lives
        # on disk (state.json + atomic shards).
        def _dump_and_exit(signum: int, frame: Any) -> None:
            active = getattr(self, "_active_executor", None)
            if active is not None:
                try:
                    active.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
            if metrics_dump_path is not None and not isinstance(metrics, NoopMetrics):
                try:
                    metrics.snapshot_rss(f"signal_{signum}")
                    _publish_cache_stats(self._store, metrics, self._policy_evaluator)
                    metrics.dump_to(metrics_dump_path)
                except Exception:
                    pass  # never let the dump itself block shutdown
            # Best-effort close of the parent's DuckDB connection so its
            # WAL is consistent on disk for a resumed run.
            try:
                self._store._store.close()
            except Exception:
                pass
            # 128 + signum is the conventional exit code for signal-killed
            # processes (130 for SIGINT, 143 for SIGTERM).
            os._exit(128 + signum)

        try:
            signal.signal(signal.SIGINT, _dump_and_exit)
            signal.signal(signal.SIGTERM, _dump_and_exit)
        except (ValueError, OSError):
            # Not running in the main thread (e.g. nested under a test
            # harness) — signal handlers aren't installable; skip silently.
            pass

        account_ids = list(self._store)

        # Compute the dependency-DAG waves up-front so the parent can
        # decide how many post-wave-0 passes to run. Wave 0 is the
        # legacy "standard edges" set; every wave > 0 fans out per
        # account against the EdgeView built from prior waves' shards.
        waves = compute_waves(self._edge_processors)
        post_wave0 = waves[1:] if len(waves) > 1 else []

        # Log the wave structure once at INFO so an operator watching the
        # build knows what's coming. Wave > 0 entries include each
        # processor's consumes set — the value is in being able to read
        # "this composite is waiting on these primitives" without grepping
        # the code. Wave 0 is too wide to dump in full; show a head/tail
        # sample instead.
        logger.info("\n%s", format_dag_summary(waves))

        # ---- Phase 1+2a: per-account workers ----
        if runner is not None:
            nodes_pending = runner.pending_accounts(PHASE_NODES, account_ids)
            standard_pending = runner.pending_accounts(PHASE_STANDARD_EDGES, account_ids)
            # Union of "needs at least one of nodes / standard edges" — a worker
            # owns both phases for its account, but only re-does the ones the
            # runner flagged.
            pending_ids = [aid for aid in account_ids if aid in set(nodes_pending) | set(standard_pending)]
            skipped = len(account_ids) - len(pending_ids)
            if skipped:
                logger.info(
                    "Phase '%s' partial — %d/%d accounts done; resuming with %d remaining",
                    PHASE_STANDARD_EDGES,
                    skipped,
                    len(account_ids),
                    len(pending_ids),
                )
            runner.enter_phase(PHASE_NODES)
        else:
            pending_ids = account_ids

        logger.info(
            "Building nodes + standard edges for %d account(s) with %d worker process(es)",
            len(pending_ids),
            max_workers,
        )

        # Cross-account aggregators so the metrics file shows total time
        # spent in each parser / processor, summed over every account worker.
        parser_totals: dict[str, float] = defaultdict(float)
        std_proc_totals: dict[str, float] = defaultdict(float)
        timings_lock = threading.Lock()

        # Per-account work runs entirely in worker processes against the
        # workdir-backed DuckDB. In-memory stores were already spilled to
        # ``workdir/store.duckdb`` above, so the path is always file-backed.
        db_path = self._store._store.path

        with metrics.phase("nodes_and_standard_edges"):
            failed_accounts = self._fan_out_processes(
                pending_ids=pending_ids,
                db_path=db_path,
                workdir=workdir,
                edge_kinds=edge_kinds,
                max_workers=max_workers,
                runner=runner,
                parser_totals=parser_totals,
                std_proc_totals=std_proc_totals,
                timings_lock=timings_lock,
            )
            # Re-open the parent's AccountDataStore read-only so the
            # graph-querying and meta-consolidation phases that run in
            # this process can still query the universe. The original
            # RW connection was closed before fan-out (workers need
            # exclusive read-only access at the file level).
            from awshound.core.storage import open_store
            self._store = AccountDataStore(
                store=open_store(db_path, read_only=True)
            )
            self._policy_evaluator = PolicyEvaluator(self._store)
            # Emit cross-account totals so ``--metrics`` shows the hottest
            # parsers and processors. Children are sorted descending by the
            # JSON writer (PhaseResult.to_dict).
            for name, total in parser_totals.items():
                metrics.record_child(f"node_parser:{name}", total)
            for name, total in std_proc_totals.items():
                metrics.record_child(f"std_edge:{name}", total)
            if failed_accounts:
                logger.warning(
                    "Build completed with %d failed account(s): %s",
                    len(failed_accounts),
                    ", ".join(aid for aid, _ in failed_accounts),
                )

        if runner is not None:
            runner.mark_phase_complete(PHASE_NODES)
            runner.mark_phase_complete(PHASE_STANDARD_EDGES)

        # ---- Phase 3+4: wave-1+ edges (always via ProcessPool) ----
        # Every wave runs through the same fan-out machinery: bulk-load
        # all prior-wave shards into a scratch edge DB, fan out per
        # account against an EdgeView constrained by each processor's
        # ``consumes``, write per-account shards.
        if post_wave0:
            self._run_post_wave0_phases(
                waves=post_wave0,
                runner=runner,
                workdir=workdir,
                max_workers=max_workers,
                edge_kinds=edge_kinds,
                metrics=metrics,
            )

        # Meta edges are emitted in their own waves now (every meta-edge
        # processor is in ALL_EDGE_PROCESSORS, with the framework's
        # post-wave suppression hook deleting their consumed constituents
        # from the unified DB). Write the post-suppression NDJSON before
        # rehydration so the in-memory ``OpenGraph`` reflects the same
        # state as the export-side view.
        #
        # Guarded by PHASE_META_CONSOLIDATION on the runner: resumes
        # against a workdir where this phase already completed leave the
        # consolidated file untouched (preserves the mtime contract that
        # ``test_resume_skips_consolidation_phase`` and downstream
        # tooling rely on).
        if runner is None or not runner.phase_complete(PHASE_META_CONSOLIDATION):
            with metrics.phase("write_consolidated_ndjson"):
                self._write_consolidated_ndjson(workdir=workdir, edge_kinds=edge_kinds)
                if runner is not None:
                    runner.mark_phase_complete(PHASE_META_CONSOLIDATION)

        # Older unit tests and ad-hoc callers expect ``self._graph`` to be
        # populated after ``build()`` (they assert on ``builder._graph.nodes``
        # directly). Rehydrate from the consolidated NDJSON post-suppression
        # so meta edges have replaced their constituents in memory too.
        #
        # The CLI opts out via ``rehydrate_in_memory=False`` — for any
        # non-trivial account set the rehydrated graph doubles peak RSS at
        # the end of the build for no benefit (``export()`` now streams
        # from the workdir on the runner=None path). The OOM at
        # ``_rehydrate_graph_from_shards`` was exactly this.
        if runner is None and rehydrate_in_memory:
            with metrics.phase("rehydrate_graph_from_shards"):
                self._rehydrate_graph_from_shards(workdir)

        # Release the builder's DuckDB connection on the way out. Build
        # is over; downstream phases (meta-consolidation, export) read
        # from disk shards only. Holding the connection open would block
        # subsequent builds in the same process — see the resume tests.
        try:
            self._store._store.close()
        except Exception:
            pass

    def _spill_in_memory_to_workdir(self, workdir: Path) -> None:
        """If ``self._store`` wraps an in-memory DuckDB, copy its contents
        to ``workdir/store.duckdb`` and rebind ``self._store`` to the
        file-backed copy. No-op when the store is already file-backed.

        Workers in the multi-process build need a path they can open via
        ``duckdb.connect(read_only=True)``. An in-memory DuckDB has no
        shareable path, so the parent has to materialise it first.
        """
        from awshound.core.storage import open_store

        if str(self._store._store.path) != ":memory:":
            return

        spill_path = workdir / "store.duckdb"
        src_con = self._store._store.connection
        # ATTACH wants the target to either not exist or be a valid
        # DuckDB file; remove any leftover from a prior aborted run.
        if spill_path.exists():
            spill_path.unlink()
        src_con.execute(f"ATTACH '{spill_path}' AS _spilled")
        src_con.execute("COPY FROM DATABASE memory TO _spilled")
        src_con.execute("DETACH _spilled")
        self._store._store.close()

        self._store = AccountDataStore(store=open_store(spill_path))
        self._policy_evaluator = PolicyEvaluator(self._store)

    def _fan_out_processes(
        self,
        *,
        pending_ids: list[str],
        db_path: Path,
        workdir: Path,
        edge_kinds: set[EdgeKind] | None,
        max_workers: int,
        runner: PipelineRunner | None,
        parser_totals: dict[str, float],
        std_proc_totals: dict[str, float],
        timings_lock: threading.Lock,
    ) -> list[tuple[str, str]]:
        """Run nodes + standard-edge phases for every pending account in a
        ``ProcessPoolExecutor``.

        Closes the parent's read-write DuckDB connection before fan-out so
        workers can each ``open_store(db_path, read_only=True)``. Workers
        return :class:`WorkerResult`; the parent merges per-account
        timings into ``parser_totals`` / ``std_proc_totals`` and writes
        ``state.json`` checkpoints for successful accounts. Failed
        accounts are logged and returned to the caller for the
        end-of-build summary.
        """
        # Release the parent's RW lock so child processes can open the
        # file read-only. CHECKPOINT first to flush any pending WAL state.
        try:
            self._store._store.connection.execute("CHECKPOINT")
        except Exception:
            pass
        self._store._store.close()

        ctx = multiprocessing.get_context("spawn")
        log_queue = ctx.Queue()
        listener = logging.handlers.QueueListener(
            log_queue,
            *logging.getLogger().handlers,
            respect_handler_level=True,
        )
        listener.start()

        edge_kinds_fz: frozenset[EdgeKind] | None = (
            frozenset(edge_kinds) if edge_kinds is not None else None
        )
        failed_accounts: list[tuple[str, str]] = []

        try:
            with ProcessPoolExecutor(
                max_workers=max_workers,
                mp_context=ctx,
                initializer=_worker_init,
                initargs=(log_queue, logging.getLogger().getEffectiveLevel()),
            ) as executor:
                self._active_executor = executor
                futures = {
                    executor.submit(
                        _account_worker_entry,
                        account_id=aid,
                        db_path=db_path,
                        workdir=workdir,
                        edge_kinds=edge_kinds_fz,
                    ): aid
                    for aid in pending_ids
                }
                bar = tqdm(
                    total=len(futures),
                    desc="Build nodes + edges",
                    unit="acct",
                    leave=False,
                )
                with logging_redirect_tqdm(), bar:
                    for fut in as_completed(futures):
                        aid = futures[fut]
                        try:
                            result = fut.result()
                        except BrokenExecutor:
                            logger.error(
                                "ProcessPoolExecutor is broken — aborting build"
                            )
                            raise
                        if result.status == "ok":
                            if runner is not None:
                                if "nodes" in result.phases_completed:
                                    runner.mark_account_phase_done(
                                        PHASE_NODES, aid
                                    )
                                if "standard_edges" in result.phases_completed:
                                    runner.mark_account_phase_done(
                                        PHASE_STANDARD_EDGES, aid
                                    )
                            with timings_lock:
                                for name, t in result.parser_timings.items():
                                    parser_totals[name] += t
                                for name, t in result.proc_timings.items():
                                    std_proc_totals[name] += t
                        else:
                            failed_accounts.append(
                                (aid, result.error_repr or "<no traceback>")
                            )
                            logger.error(
                                "Account %s failed during build:\n%s",
                                aid,
                                result.error_repr,
                            )
                        bar.update(1)
        finally:
            self._active_executor = None
            listener.stop()

        return failed_accounts

    # ------------------------------------------------------------------ #
    # Shard rehydration (transitional, removed in Steps 6/8/9)           #
    # ------------------------------------------------------------------ #

    def _rehydrate_graph_from_shards(self, workdir: Path) -> None:
        """Load every NDJSON shard back into ``self._graph``.

        Transitional helper. Streams ``nodes/*.ndjson`` then
        ``edges/*.standard.ndjson`` from ``workdir`` and reconstructs
        ``bhopengraph.Node`` / ``Edge`` objects via their ``from_dict``
        classmethods. Required by the legacy graph-querying phase and the
        existing in-memory meta-edge consolidator. Steps 6 (streaming JSON
        writer), 8 (streaming consolidation) and 9 (streaming traversable
        index) eliminate this re-load.
        """
        nodes_dir = workdir / "nodes"
        edges_dir = workdir / "edges"

        batch_size = 5000

        if nodes_dir.is_dir():
            node_count = 0
            for shard in sorted(nodes_dir.glob("*.ndjson")):
                batch: list[Node] = []
                with shard.open("r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        node_dict = json.loads(line)
                        node = Node.from_dict(node_dict)
                        if node is None:
                            logger.warning(
                                "Skipping malformed node in %s: %s", shard, line[:120]
                            )
                            continue
                        batch.append(node)
                        if len(batch) >= batch_size:
                            self._graph.add_nodes(batch)
                            node_count += len(batch)
                            batch = []
                if batch:
                    self._graph.add_nodes(batch)
                    node_count += len(batch)
            logger.info("Rehydrated %d nodes from shards", node_count)

        # Prefer the post-suppression consolidated NDJSON (written by
        # _write_consolidated_ndjson) over raw shards — that file
        # already reflects framework suppression of consumed constituents.
        consolidated = workdir / "edges.consolidated.ndjson"
        if consolidated.exists():
            edge_shards = [consolidated]
        else:
            edge_shards = sorted(
                [*edges_dir.glob("*.standard.ndjson"), *edges_dir.glob("*.querying.ndjson")]
            ) if edges_dir.is_dir() else []

        if edge_shards:
            edge_count = 0
            for shard in edge_shards:
                batch_e: list[Edge] = []
                with shard.open("r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        edge_dict = json.loads(line)
                        edge = Edge.from_dict(edge_dict)
                        if edge is None:
                            logger.warning(
                                "Skipping malformed edge in %s: %s", shard, line[:120]
                            )
                            continue
                        batch_e.append(edge)
                        if len(batch_e) >= batch_size:
                            self._graph.add_edges(batch_e)
                            edge_count += len(batch_e)
                            batch_e = []
                if batch_e:
                    self._graph.add_edges(batch_e)
                    edge_count += len(batch_e)
            logger.info("Rehydrated %d edges from shards", edge_count)

    # ------------------------------------------------------------------ #
    # Wave-aware runner for processors that consume prior-wave edges     #
    # ------------------------------------------------------------------ #

    def _run_post_wave0_phases(
        self,
        *,
        waves: list[list[Any]],
        runner: PipelineRunner | None,
        workdir: Path,
        max_workers: int,
        edge_kinds: set[EdgeKind] | None,
        metrics: PipelineMetrics | NoopMetrics,
    ) -> None:
        """Iterate every wave > 0 from the topo-sorted DAG.

        For each wave:

        1. Bulk-load every NDJSON shard written by waves ``0..N-1`` into
           a scratch DuckDB at ``{workdir}/edges.duckdb``.
        2. Fan out per-account workers that run every processor in this
           wave against a :class:`DuckDBEdgeView` over the scratch DB.
        3. Workers write per-account shards
           ``edges/{account}.wave{N}.ndjson`` atomically.

        State tracking: every wave > 0 currently checkpoints under the
        legacy ``PHASE_GRAPH_QUERYING_EDGES`` bucket so resume behaves
        identically to the pre-refactor build. Per-wave granularity is
        deferred to commit 5.

        When *runner* is supplied, per-account completion is checkpointed
        in ``state.json`` and resume skips already-finished accounts.
        """
        if runner is not None and runner.phase_complete(PHASE_GRAPH_QUERYING_EDGES):
            logger.info(
                "Phase '%s' already complete — skipping", PHASE_GRAPH_QUERYING_EDGES
            )
            return

        if runner is not None:
            runner.enter_phase(PHASE_GRAPH_QUERYING_EDGES)

        account_ids = list(self._store)
        if runner is not None:
            pending_ids = runner.pending_accounts(PHASE_GRAPH_QUERYING_EDGES, account_ids)
            skipped = len(account_ids) - len(pending_ids)
            if skipped:
                logger.info(
                    "Phase '%s' partial — %d/%d accounts done; resuming with %d remaining",
                    PHASE_GRAPH_QUERYING_EDGES,
                    skipped,
                    len(account_ids),
                    len(pending_ids),
                )
        else:
            pending_ids = account_ids

        if not pending_ids:
            if runner is not None:
                runner.mark_phase_complete(PHASE_GRAPH_QUERYING_EDGES)
            return

        db_path = self._store._store.path
        # Workers open the DuckDB file read-only; the parent must release
        # its connection (DuckDB allows many RO or one RW per file, not a
        # mix). We reopen RO after the workers complete.
        self._store._store.close()

        wave_proc_totals: dict[str, float] = defaultdict(float)
        wave_timings_lock = threading.Lock()
        failed_accounts: list[tuple[str, str]] = []

        # Persistent unified edge.duckdb: incremental ingest after each
        # wave instead of rebuilding from accumulated shards every time.
        # A single table for the whole build is what makes post-wave
        # suppression survive across waves (a rebuild from immutable
        # shards would undo it).
        edges_dir = workdir / "edges"
        scratch_db_path = workdir / _EDGE_SCRATCH_FILENAME
        if scratch_db_path.exists():
            scratch_db_path.unlink()

        # Initial ingest: wave-0 outputs (``*.standard.ndjson``). Wave 1
        # workers will see these via their DuckDBEdgeView.
        with metrics.phase("build_scratch_edge_db_wave_0_ingest"):
            append_shards_to_edge_db(
                scratch_db_path,
                sorted(edges_dir.glob("*.standard.ndjson")),
            )

        for wave_offset, wave in enumerate(waves):
            wave_idx = wave_offset + 1  # wave 0 is handled elsewhere
            active_procs = [
                p for p in wave
                if edge_kinds is None or (p.edge_kinds & edge_kinds)
            ]
            if not active_procs:
                # Nothing to do this wave; the DB stays as-is for the
                # next iteration.
                continue

            logger.info(
                "Wave %d: %d processor(s) over %d account(s) with %d worker process(es)",
                wave_idx,
                len(active_procs),
                len(pending_ids),
                max_workers,
            )

            ctx = multiprocessing.get_context("spawn")
            log_queue = ctx.Queue()
            listener = logging.handlers.QueueListener(
                log_queue,
                *logging.getLogger().handlers,
                respect_handler_level=True,
            )
            listener.start()

            edge_kinds_fz: frozenset[EdgeKind] | None = (
                frozenset(edge_kinds) if edge_kinds is not None else None
            )

            proc_class_names = tuple(type(p).__name__ for p in active_procs)
            # Wave 1 keeps the legacy ``.querying.ndjson`` suffix so the
            # consolidator + rehydration paths still pick it up. Future
            # waves use a wave-N suffix.
            shard_suffix = ".querying.ndjson" if wave_idx == 1 else f".wave{wave_idx}.ndjson"
            phase_name = "graph_querying_edges" if wave_idx == 1 else f"wave_{wave_idx}_edges"

            with metrics.phase(phase_name):
                try:
                    with ProcessPoolExecutor(
                        max_workers=max_workers,
                        mp_context=ctx,
                        initializer=_worker_init,
                        initargs=(log_queue, logging.getLogger().getEffectiveLevel()),
                    ) as executor:
                        self._active_executor = executor
                        futures = {
                            executor.submit(
                                _account_wave_worker_entry,
                                account_id=aid,
                                db_path=db_path,
                                workdir=workdir,
                                scratch_db_path=scratch_db_path,
                                wave_idx=wave_idx,
                                processor_class_names=proc_class_names,
                                edge_kinds=edge_kinds_fz,
                                shard_suffix=shard_suffix,
                                phase_name=phase_name,
                            ): aid
                            for aid in pending_ids
                        }
                        bar = tqdm(
                            total=len(futures),
                            desc=f"Wave {wave_idx} edges",
                            unit="acct",
                            leave=False,
                        )
                        with logging_redirect_tqdm(), bar:
                            for fut in as_completed(futures):
                                aid = futures[fut]
                                try:
                                    result = fut.result()
                                except BrokenExecutor:
                                    logger.error(
                                        "ProcessPoolExecutor is broken during"
                                        " wave-%d phase — aborting",
                                        wave_idx,
                                    )
                                    raise
                                if result.status == "ok":
                                    if (
                                        runner is not None
                                        and wave_idx == 1
                                        and phase_name in result.phases_completed
                                    ):
                                        runner.mark_account_phase_done(
                                            PHASE_GRAPH_QUERYING_EDGES, aid
                                        )
                                    with wave_timings_lock:
                                        for name, t in result.proc_timings.items():
                                            wave_proc_totals[name] += t
                                else:
                                    failed_accounts.append(
                                        (aid, result.error_repr or "<no traceback>")
                                    )
                                    logger.error(
                                        "Account %s failed during wave %d:\n%s",
                                        aid, wave_idx, result.error_repr,
                                    )
                                bar.update(1)
                finally:
                    self._active_executor = None
                    listener.stop()

            # Ingest this wave's freshly-written shards into the unified
            # DB so the next wave's workers see them; then apply the
            # framework's suppression hook so lower-priority processors
            # in later waves naturally skip pairs higher-priority ones
            # have already consumed.
            with metrics.phase(f"ingest_wave_{wave_idx}_shards"):
                append_shards_to_edge_db(
                    scratch_db_path,
                    sorted(edges_dir.glob(f"*{shard_suffix}")),
                )
            with metrics.phase(f"suppress_wave_{wave_idx}"):
                deleted = apply_wave_suppression(scratch_db_path, active_procs)
                if deleted:
                    logger.info(
                        "Wave %d suppression: %d constituent row(s) removed",
                        wave_idx, deleted,
                    )

        for name, total in wave_proc_totals.items():
            metrics.record_child(f"wave_edge:{name}", total)
        if failed_accounts:
            logger.warning(
                "Wave-1+ phases completed with %d failed account(s): %s",
                len(failed_accounts),
                ", ".join(aid for aid, _ in failed_accounts),
            )

        # Reopen the parent's store RO so subsequent phases (consolidation,
        # rehydration for the no-runner export path) can read it.
        from awshound.core.storage import open_store
        self._store = AccountDataStore(store=open_store(db_path, read_only=True))
        self._policy_evaluator = PolicyEvaluator(self._store)

        if runner is not None:
            runner.mark_phase_complete(PHASE_GRAPH_QUERYING_EDGES)

    # ------------------------------------------------------------------ #
    # Meta-edge consolidation                                            #
    # ------------------------------------------------------------------ #

    def _write_consolidated_ndjson(
        self,
        *,
        workdir: Path,
        edge_kinds: set[EdgeKind] | None = None,
    ) -> None:
        """Stream the unified edge DB to ``edges.consolidated.ndjson``.

        Single-purpose helper called at the tail of every build. By this
        point the wave runner has emitted every edge (including meta
        edges as regular wave processors) and applied framework
        suppression via :func:`apply_wave_suppression`, so this is a
        pure ``SELECT * FROM edge`` into NDJSON.

        Falls back to a build-from-shards path when the unified DB
        doesn't exist — covers the case where ``_run_post_wave0_phases``
        was skipped (e.g. ``edge_kinds`` filter that excluded every
        non-standard wave).
        """
        edges_dir = workdir / "edges"
        output_path = workdir / "edges.consolidated.ndjson"
        db_path = workdir / _EDGE_SCRATCH_FILENAME

        if not db_path.exists():
            all_shards = (
                sorted(edges_dir.glob("*.standard.ndjson"))
                + sorted(edges_dir.glob("*.querying.ndjson"))
            )
            for extra in sorted(edges_dir.glob("*.wave*.ndjson")):
                all_shards.append(extra)
            rows_added = append_shards_to_edge_db(db_path, all_shards)
            logger.info(
                "Unified edge DB (fallback build): %d shard(s), %d row(s)",
                len(all_shards), rows_added,
            )
            # In the fallback path the wave runner never applied
            # suppression, so do it once here against every registered
            # processor with a non-empty ``suppresses`` set.
            registered = [cls() for cls in ALL_EDGE_PROCESSORS]
            apply_wave_suppression(db_path, registered)

        stream_unified_table_to_ndjson(db_path, output_path, edge_kinds=edge_kinds)
        logger.info("Consolidated edge NDJSON written to %s", output_path)

    def _build_s3_context(self) -> dict:
        """Build S3 context kwargs for edge processors.

        Aggregates S3 data from all accounts so that cross-account
        principals are evaluated against all buckets.

        Returns:
            Dict with ``s3_bucket_arns`` and ``s3_evaluator`` if any S3
            data is available, otherwise an empty dict.
        """
        all_bucket_arns: list[str] = []
        bucket_configs: dict[str, S3BucketConfig] = {}
        account_public_access_blocks: dict[str, dict] = {}

        for account_id in self._store:
            s3_data = self._store.get_s3_data(account_id)
            if s3_data is None:
                continue

            # Collect account-level BPA settings
            account_bpa = s3_data.get("AccountPublicAccessBlock", {})
            if account_bpa:
                account_public_access_blocks[account_id] = account_bpa

            bucket_arns = self._store.get_s3_bucket_arns(account_id)
            if not bucket_arns:
                continue

            all_bucket_arns.extend(bucket_arns)

            for bucket in s3_data.get("Buckets", []):
                arn = bucket.get("Arn", "")
                if not arn:
                    continue
                bucket_configs[arn] = S3BucketConfig(
                    bucket_arn=arn,
                    bucket_policy=bucket.get("BucketPolicy"),
                    acl=bucket.get("Acl"),
                    block_public_access=bucket.get("PublicAccessBlock"),
                    ownership_controls=bucket.get("OwnershipControls"),
                    owner_account_id=account_id,
                )

        if not all_bucket_arns:
            return {}

        s3_evaluator = S3PolicyEvaluator(
            iam_evaluator=self._policy_evaluator,
            bucket_configs=bucket_configs,
            account_public_access_blocks=account_public_access_blocks,
        )

        # Build object-level context
        all_object_arns: list[str] = []
        s3_objects_by_bucket: dict[str, list[str]] = {}

        for account_id in self._store:
            s3_data = self._store.get_s3_data(account_id)
            if s3_data is None:
                continue

            for bucket in s3_data.get("Buckets", []):
                bucket_name = bucket.get("Name", "")
                if not bucket_name:
                    continue
                bucket_arn = bucket.get("Arn", f"arn:aws:s3:::{bucket_name}")
                for obj in bucket.get("Objects", []):
                    key = obj.get("Key", "")
                    if key:
                        obj_arn = f"arn:aws:s3:::{bucket_name}/{key}"
                        all_object_arns.append(obj_arn)
                        s3_objects_by_bucket.setdefault(bucket_arn, []).append(obj_arn)

        return {
            "s3_bucket_arns": all_bucket_arns,
            "s3_evaluator": s3_evaluator,
            "s3_object_arns": all_object_arns,
            "s3_objects_by_bucket": s3_objects_by_bucket,
        }

    def _build_lambda_context(self) -> dict:
        """Build Lambda context kwargs for edge processors.

        Aggregates Lambda resource policies from all accounts so that
        cross-account principals are evaluated against all functions.

        Returns:
            Dict with ``lambda_evaluator`` if any Lambda resource policies
            are available, otherwise an empty dict.
        """
        all_resource_policies: dict[str, dict] = {}

        for account_id in self._store:
            policies = self._store.get_lambda_resource_policies(account_id)
            all_resource_policies.update(policies)

        if not all_resource_policies:
            return {}

        lambda_evaluator = LambdaResourcePolicyEvaluator(
            iam_evaluator=self._policy_evaluator,
            function_resource_policies=all_resource_policies,
        )

        return {
            "lambda_evaluator": lambda_evaluator,
        }

    def export(self, path: Path, *, runner: PipelineRunner | None = None) -> None:
        """Write the built graph to a JSON file via the streaming writer.

        Three paths, in priority order:

        * **Runner path:** when *runner* is supplied the writer streams
          ``nodes/*.ndjson`` and ``edges.consolidated.ndjson`` straight
          from the runner's workdir. ``self._graph`` is not read; the
          runner marks ``PHASE_WRAP`` so a resumed run skips export.
        * **Workdir-streaming path:** when *runner* is ``None`` but
          ``self._workdir`` is populated (the common case — every
          ``build()`` sets it), stream from there. Peak in-memory cost
          is one NDJSON line. This is what avoids the rehydration OOM
          on large account sets.
        * **Legacy in-memory path:** when neither a runner nor a workdir
          is available (callers that hand-populate ``self._graph``
          without going through ``build()``), stream from
          ``self._graph``. Preserved for unit tests / direct API users.

        Args:
            path: Destination file path.
            runner: Optional :class:`PipelineRunner` whose workdir
                contains the per-account shards + consolidated edges.
        """
        path.parent.mkdir(parents=True, exist_ok=True)

        if runner is not None:
            if runner.phase_complete(PHASE_WRAP) and path.is_file():
                logger.info(
                    "Phase '%s' already complete; output %s exists — skipping export",
                    PHASE_WRAP,
                    path,
                )
                return

            workdir = runner.workdir
            nodes_dir = workdir / "nodes"
            consolidated = workdir / "edges.consolidated.ndjson"

            stream_graph_to_file(
                path,
                nodes=_iter_nodes_from_shards(nodes_dir),
                edges=_iter_edges_from_consolidated(consolidated),
                source_kind="awshound",
                indent=2,
            )
            runner.mark_phase_complete(PHASE_WRAP)
            logger.info("Exported graph to %s (streamed from %s)", path, workdir)
            return

        if self._workdir is not None:
            nodes_dir = self._workdir / "nodes"
            consolidated = self._workdir / "edges.consolidated.ndjson"
            stream_graph_to_file(
                path,
                nodes=_iter_nodes_from_shards(nodes_dir),
                edges=_iter_edges_from_consolidated(consolidated),
                source_kind="awshound",
                indent=2,
            )
            logger.info("Exported graph to %s (streamed from %s)", path, self._workdir)
            return

        stream_graph_to_file(
            path,
            nodes=(encode_node_dict(n.to_dict()) for n in self._graph.nodes.values()),
            edges=(encode_edge_dict(e.to_dict()) for e in self._graph.edges.values()),
            source_kind="awshound",
            indent=2,
        )
        logger.info("Exported graph to %s", path)

    def close(self) -> None:
        """Release any temp dir this builder created during ``build()``.

        Idempotent. Caller-supplied workdirs are never touched — only the
        one allocated when ``build()`` was called without ``workdir`` and
        without a runner. ``TemporaryDirectory`` also self-cleans on GC,
        but calling ``close()`` makes the timing deterministic (useful in
        the CLI's post-export shutdown path).
        """
        if self._owned_tempdir is not None:
            try:
                self._owned_tempdir.cleanup()
            except Exception:
                logger.debug("Tempdir cleanup raised; ignoring", exc_info=True)
            self._owned_tempdir = None
            self._workdir = None

    def __enter__(self) -> GraphBuilder:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------- #
# Module-level streaming helpers for the runner export path              #
# ---------------------------------------------------------------------- #


def _iter_nodes_from_shards(nodes_dir: Path) -> Iterator[str]:
    """Yield raw JSON object strings from every ``nodes/*.ndjson`` shard.

    Files are listed deterministically (sorted by name) so re-runs
    produce byte-identical output for the same shard set.

    Each yielded string is one valid JSON object — the exact shape the
    final ``graph.nodes[]`` array expects — so ``stream_graph_to_file``
    can splice it verbatim. Skipping the ``json.loads`` here (and the
    matching ``json.dumps`` in the writer) is the bulk of the export
    speed-up at multi-million-node scale.
    """
    if not nodes_dir.is_dir():
        return
    for shard in sorted(nodes_dir.glob("*.ndjson")):
        with shard.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                yield encode_node_line(line)


def _iter_edges_from_consolidated(path: Path) -> Iterator[str]:
    """Yield raw JSON object strings from the consolidated NDJSON file.

    Returns an empty iterator when *path* does not exist (e.g. a build
    that produced zero edges, which is rare but legal). Same verbatim-
    splice contract as :func:`_iter_nodes_from_shards`.
    """
    if not path.is_file():
        return
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            yield encode_edge_line(line)
