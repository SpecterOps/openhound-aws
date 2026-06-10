"""Process-parallel directory ingest via shard-and-merge.

The per-file ingest work — ``json.load`` → reshape → serialise blob columns →
``DataFrame`` → ``con.append`` — is pure-Python CPU and therefore GIL-bound, so
threads can't speed it up. To use all cores we fan files out across *processes*:
each worker ingests its slice into a private DuckDB shard using the normal
:func:`_ingest_one_file` path (no IPC of row data), then the parent merges the
shards into the real store with native columnar ``INSERT``.

Correctness rests on disjoint primary keys across shards: every account's rows
for a given table come from a single input file, which lands in a single shard.
The one legitimate cross-shard duplicate is AWS-managed policies (shared,
identical across accounts); ``INSERT OR REPLACE`` keeps one. The merge therefore
assumes an empty target — i.e. a fresh ingest, which is what sharding is for.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, wait
from pathlib import Path
from typing import TYPE_CHECKING

from tqdm.auto import tqdm
from tqdm.contrib.logging import logging_redirect_tqdm

if TYPE_CHECKING:
    from multiprocessing.sharedctypes import SynchronizedBase

    from awshound.core.models.account_data import AccountDataStore
    from awshound.core.models.s3_filter import S3FilterConfig

logger = logging.getLogger(__name__)

# Per-worker buffer pool is capped at this many MB. Streaming ingest doesn't
# need a big pool, and an unbounded one (DuckDB's default ~80% of RAM, per
# connection) makes N shards sum past total RAM and swap. DuckDB spills to the
# shard's disk past this.
_MAX_BUFFER_MB = 2048

# WAL size that triggers a checkpoint, per worker. DuckDB's default is 16MB,
# which every multi-hundred-MB GAAD file trips — so it checkpoints after *every*
# file, and checkpoint cost grows with the shard, making per-file ingest decay
# (profiled as ~70% of worker CPU landing in the post-append commit). A larger
# threshold batches the checkpoint over many files (flat throughput) while still
# bounding the not-yet-checkpointed rows held in memory (~this much per worker).
_CHECKPOINT_MB = 1024

# Per-worker handle to the shared file counter. A Synchronized Value can only
# cross the process boundary by inheritance (it refuses to pickle through the
# executor's call queue), so it's handed to each spawned worker via the pool
# initializer and stashed here rather than passed as a submit() argument.
_PROGRESS: SynchronizedBase | None = None


def _init_worker(progress: SynchronizedBase) -> None:
    """Pool initializer: stash the inherited shared counter in the worker."""
    global _PROGRESS
    _PROGRESS = progress


def _partition_by_size(files: list[Path], buckets: int) -> list[list[Path]]:
    """Balance *files* across *buckets* by byte size (largest-first / LPT).

    File sizes are skewed (big GAAD/S3 dumps among small ones), so balancing by
    bytes keeps wall-clock near ``total / buckets`` instead of one shard lagging.
    """
    sized = sorted(files, key=lambda p: p.stat().st_size, reverse=True)
    shards: list[list[Path]] = [[] for _ in range(buckets)]
    loads = [0] * buckets
    for path in sized:
        i = loads.index(min(loads))
        shards[i].append(path)
        loads[i] += path.stat().st_size
    return [s for s in shards if s]


def _shard_worker(
    file_paths: list[str],
    shard_db_path: str,
    s3_filter: S3FilterConfig,
    buffer_mb: int,
    checkpoint_mb: int,
) -> dict[str, object]:
    """Ingest *file_paths* into a fresh DuckDB shard via the normal add_* path.

    Runs in a spawned subprocess. Returns per-service counts; the shard file is
    the payload the parent merges. The worker bumps the inherited ``_PROGRESS``
    counter once per file so the parent can drive a per-file progress bar —
    shards finish in a clump near the end, so a shard-granular bar would sit at
    0 for the whole run and then jump.

    Streaming, bounded-memory ingest: each file is parsed, written, and dropped
    before the next. Two settings keep it both bounded and flat:

    * ``buffer_mb`` caps DuckDB's buffer pool — DuckDB otherwise grabs ~80% of
      *system* RAM per connection, so N shards on one box sum past total RAM and
      the machine swaps. With a bounded pool DuckDB spills to the shard's disk.
    * ``checkpoint_mb`` raises the WAL checkpoint threshold off its 16MB default
      so the shard isn't checkpointed after every file (checkpoint cost grows
      with the shard, so per-file checkpointing decays throughput). Sized to keep
      the not-yet-checkpointed rows held in memory bounded alongside the pool.
    """
    from awshound.core.ingestion.input_dir import _ingest_one_file
    from awshound.core.models.account_data import AccountDataStore

    store = AccountDataStore(db_path=shard_db_path)
    con = store._con
    con.execute("SET preserve_insertion_order=false")
    con.execute(f"PRAGMA memory_limit='{buffer_mb}MB'")
    con.execute(f"SET checkpoint_threshold='{checkpoint_mb}MB'")
    counts: dict[str, int] = {}
    skipped = 0
    trace = bool(os.environ.get("AWSHOUND_INGEST_TRACE"))
    skipped_paths: list[str] = []
    try:
        for raw in file_paths:
            # No per-file swallow: a read/parse/write failure propagates and
            # aborts the worker loudly (surfaces as a BrokenProcessPool in the
            # parent) instead of being silently counted as skipped.
            service = _ingest_one_file(Path(raw), store, s3_filter)
            if service is None:
                skipped += 1
                if trace:
                    skipped_paths.append(raw)
            else:
                counts[service] = counts.get(service, 0) + 1
            # Bump per file (consumed, not succeeded) so the bar tracks files.
            if _PROGRESS is not None:
                with _PROGRESS.get_lock():
                    _PROGRESS.value += 1
    finally:
        store._store.close()  # flush + close so the parent can ATTACH it
    result: dict[str, object] = {"counts": counts, "skipped": skipped}
    if trace:
        result["skipped_paths"] = skipped_paths
    return result


def _merge_shard(store: AccountDataStore, shard_path: str, tables: list[str]) -> None:
    """Copy every table from the shard into the main store.

    ``INSERT OR REPLACE`` so rows that legitimately repeat across shards — shared
    AWS-managed policies, and any account whose files were split across shards —
    dedup on the primary key (last shard wins) instead of violating it.
    """
    con = store._con
    con.execute(f"ATTACH '{shard_path}' AS _shard (READ_ONLY)")
    try:
        for table in tables:
            con.execute(f"INSERT OR REPLACE INTO {table} SELECT * FROM _shard.{table}")
    finally:
        con.execute("DETACH _shard")


def ingest_directory_parallel(
    files: list[Path],
    store: AccountDataStore,
    s3_filter: S3FilterConfig,
    workers: int,
) -> tuple[dict[str, int], int]:
    """Fan *files* across *workers* subprocesses, then merge into *store*.

    Returns ``(counts_by_service, skipped)``. The caller guarantees *store* is a
    persistent (on-disk) store with an empty target.
    """
    shards = _partition_by_size(files, workers)
    tables = [
        row[0]
        for row in store._fetchall(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
        )
    ]
    counts: dict[str, int] = {}
    skipped = 0
    ctx = multiprocessing.get_context("spawn")
    # Shared per-file counter the workers bump; the parent polls it to drive the
    # bar smoothly instead of jumping in shard-sized steps at the very end.
    progress = ctx.Value("Q", 0)
    # Give each worker a slice of RAM for its buffer pool, but cap it: a big pool
    # per worker would sum past total RAM and swap. Floor at 512MB so DuckDB can
    # still spill, ceil at _MAX_BUFFER_MB since streaming ingest doesn't need more.
    import os
    total_mb = (os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")) // (1024 * 1024)
    buffer_mb = min(_MAX_BUFFER_MB, max(512, int(total_mb * 0.40 / len(shards))))
    # Checkpoint-pending rows sit in memory on top of the buffer pool, so size
    # the threshold to fit: never more than half the per-worker pool, capped at
    # _CHECKPOINT_MB. Keeps (buffer + pending) x workers within RAM.
    checkpoint_mb = max(256, min(_CHECKPOINT_MB, buffer_mb // 2))
    # Stage shards next to the target store (typically a roomy --workdir disk),
    # not the default temp dir which may be small.
    stage_root = Path(store._store.path).parent if str(store._store.path) != ":memory:" else None
    with tempfile.TemporaryDirectory(prefix="awshound-shard-", dir=stage_root) as tmpdir:
        shard_paths = [str(Path(tmpdir) / f"shard-{i}.duckdb") for i in range(len(shards))]
        logger.info(
            "Ingesting %d file(s) across %d subprocess shard(s) "
            "(%dMB buffer + %dMB checkpoint/worker)",
            len(files), len(shards), buffer_mb, checkpoint_mb,
        )
        # The bar tracks files via the shared counter the workers bump; we poll
        # it on a short timeout while the shards run. leave=False so the bar
        # clears on completion; logging is redirected through tqdm.write so log
        # lines don't clobber it.
        bar = tqdm(total=len(files), desc="Ingest", unit="file", leave=False)
        t_parse = time.perf_counter()
        with logging_redirect_tqdm(), bar:
            with ProcessPoolExecutor(
                max_workers=len(shards),
                mp_context=ctx,
                initializer=_init_worker,
                initargs=(progress,),
            ) as executor:
                futures = {
                    executor.submit(
                        _shard_worker, [str(p) for p in shard], sp, s3_filter, buffer_mb, checkpoint_mb
                    ): len(shard)
                    for shard, sp in zip(shards, shard_paths, strict=True)
                }
                pending = set(futures)
                done_shards = 0
                skipped_paths: list[str] = []
                while pending:
                    finished, pending = wait(pending, timeout=0.25)
                    bar.n = progress.value
                    bar.refresh()
                    for fut in finished:
                        result = fut.result()
                        for svc, n in result["counts"].items():  # type: ignore[union-attr]
                            counts[svc] = counts.get(svc, 0) + n
                        skipped += result["skipped"]  # type: ignore[operator]
                        skipped_paths.extend(result.get("skipped_paths", []))  # type: ignore[arg-type]
                        done_shards += 1
                        logger.info("Shard %d/%d ingested", done_shards, len(shards))
                bar.n = progress.value
                bar.refresh()
                # Worker warnings don't surface across the spawn boundary, so log
                # the skipped (unrecognised-shape) files here from what they
                # returned. Only populated when AWSHOUND_INGEST_TRACE is set.
                for p in skipped_paths:
                    logger.warning("INGEST TRACE: skipped (unrecognised shape): %s", p)
            parse_s = time.perf_counter() - t_parse

            # Single writer owns the target; merge shards sequentially. Reset the
            # bar before relabelling so it doesn't flash the old file count under
            # the new "Merge" description.
            t_merge = time.perf_counter()
            bar.unit = "shard"
            bar.reset(total=len(shard_paths))
            bar.set_description("Merge")
            store._con.execute("SET preserve_insertion_order=false")
            # The merge copies every shard into the target — another full write
            # pass. Raise the target's checkpoint threshold too, else it
            # re-checkpoints the growing main DB after every ~16MB (the same
            # per-file decay that slows the shard phase).
            store._con.execute(f"SET checkpoint_threshold='{checkpoint_mb}MB'")
            for i, shard_path in enumerate(shard_paths, start=1):
                _merge_shard(store, shard_path, tables)
                bar.update(1)
                logger.info("Merged shard %d/%d", i, len(shard_paths))
        logger.info(
            "PHASE TIMING: parse+shard=%.1fs  merge=%.1fs",
            parse_s, time.perf_counter() - t_merge,
        )

    # Merges bypass __setitem__, which maintains the in-memory account mirror the
    # graph builder reads; refresh it from the table.
    store._known_existing_accounts = {
        row[0]
        for row in store._fetchall(
            "SELECT DISTINCT account_id FROM collection_status WHERE service = 'iam'"
        )
    }
    # Same bypass for the principal read-side snapshot/caches: invalidate so the
    # builder loads them fresh from the merged table.
    store._principal_blob_snapshot = None
    store._principal_metadata_cache.clear()
    store._resource_metadata_cache.clear()
    return counts, skipped
