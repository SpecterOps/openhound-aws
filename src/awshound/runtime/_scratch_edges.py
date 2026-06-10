"""Scratch DuckDB table used for cross-account edge queries in wave 1+.

The cumulative edge set produced by wave 0 (and amended in later waves)
is bulk-loaded once into a single DuckDB file under the workdir and then
queried read-only by per-account workers. Centralised here so
:mod:`awshound.runtime.builder` stays under the project's 500-line
ceiling.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import duckdb
from tqdm.auto import tqdm
from tqdm.contrib.logging import logging_redirect_tqdm

logger = logging.getLogger(__name__)


EDGE_SCRATCH_FILENAME = "edges.duckdb"


_EDGE_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS edge (
        start_node     VARCHAR NOT NULL,
        end_node       VARCHAR NOT NULL,
        kind           VARCHAR NOT NULL,
        account_id     VARCHAR NOT NULL,
        is_traversable BOOLEAN NOT NULL,
        properties     JSON
    )
"""

_EDGE_TABLE_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_edge_kind         ON edge(kind)",
    "CREATE INDEX IF NOT EXISTS idx_edge_end_kind     ON edge(end_node, kind)",
    "CREATE INDEX IF NOT EXISTS idx_edge_start_kind   ON edge(start_node, kind)",
)


def build_scratch_edge_db(
    workdir: Path,
    shard_globs: Iterable[str],
) -> Path:
    """Bulk-load every edge from NDJSON shards matching *shard_globs* into
    a scratch DuckDB file at ``{workdir}/edges.duckdb``. Returns the path.

    Uses DuckDB's native ``read_json`` reader to parse and ingest every
    shard in parallel — a single ``CREATE TABLE AS SELECT`` that beats
    a Python loop on multi-GB orgs by ~10x.

    The resulting ``edge`` table is indexed for the queries issued by
    :class:`~awshound.core.graph.edges.edge_view.DuckDBEdgeView`.

    The parent must call this *after* all shards from the prior wave
    have been written and *before* opening the scratch file read-only
    in workers (DuckDB does not allow mixed RW + RO on the same file).
    """
    edges_dir = workdir / "edges"
    scratch_path = workdir / EDGE_SCRATCH_FILENAME
    if scratch_path.exists():
        scratch_path.unlink()

    shards: list[Path] = []
    for pattern in shard_globs:
        shards.extend(edges_dir.glob(pattern))
    shards = sorted(set(shards))

    if not shards:
        _create_empty_edge_table(scratch_path)
        logger.info("Built empty scratch edge DB (no shards)")
        return scratch_path

    expected_lines = _count_non_empty_lines(shards)
    shard_strs = [str(s) for s in shards]

    con = duckdb.connect(str(scratch_path), read_only=False)
    try:
        logger.info(
            "Bulk-loading %d edge shards (%d non-empty lines) via DuckDB read_json",
            len(shards), expected_lines,
        )
        con.execute(_bulk_load_sql(create_table=True), [shard_strs])
        edge_count = con.execute("SELECT COUNT(*) FROM edge").fetchone()[0]

        # Sanity-check: re-read counting parseable rows and compare to
        # the pre-scan. A diff means some lines were skipped under
        # ignore_errors — log them so an upstream writer bug is
        # actionable.
        parsed_lines = con.execute(
            """
            SELECT COUNT(*) FROM read_json(
                ?, format='newline_delimited',
                columns={'kind': 'VARCHAR'},
                ignore_errors=true
            )
            """,
            [shard_strs],
        ).fetchone()[0]
        if parsed_lines < expected_lines:
            _log_malformed_lines(shards, expected_lines, parsed_lines)

        for ddl in _EDGE_TABLE_INDEXES:
            con.execute(ddl.replace("IF NOT EXISTS ", ""))
        con.execute("CHECKPOINT")
    finally:
        con.close()

    logger.info(
        "Built scratch edge DB: %d edges / %d lines at %s",
        edge_count, expected_lines, scratch_path,
    )
    return scratch_path


def append_shards_to_edge_db(
    db_path: Path,
    shard_paths: Iterable[Path],
) -> int:
    """Incremental ingest into the persistent unified edge table.

    Creates the table + indexes on first call; subsequent calls
    ``INSERT INTO edge SELECT ...`` from the newly-supplied shards. The
    caller is responsible for passing each shard exactly once across
    the build; duplicates would surface as duplicate rows in the table.

    Returns the number of rows inserted by this call.
    """
    shards = [Path(p) for p in shard_paths if Path(p).exists()]
    if not shards:
        # Still ensure table/indexes exist so downstream readers can open.
        con = duckdb.connect(str(db_path), read_only=False)
        try:
            con.execute(_EDGE_TABLE_DDL)
            for ddl in _EDGE_TABLE_INDEXES:
                con.execute(ddl)
            con.execute("CHECKPOINT")
        finally:
            con.close()
        return 0

    shard_strs = [str(s) for s in shards]
    con = duckdb.connect(str(db_path), read_only=False)
    try:
        con.execute(_EDGE_TABLE_DDL)
        before = con.execute("SELECT COUNT(*) FROM edge").fetchone()[0]
        con.execute(_bulk_load_sql(create_table=False), [shard_strs])
        after = con.execute("SELECT COUNT(*) FROM edge").fetchone()[0]
        for ddl in _EDGE_TABLE_INDEXES:
            con.execute(ddl)
        con.execute("CHECKPOINT")
        return after - before
    finally:
        con.close()


def apply_wave_suppression(
    db_path: Path,
    wave_processors: Iterable[Any],
) -> int:
    """Run the post-wave suppression step against the unified DB.

    For each processor whose ``suppresses`` set is non-empty, deletes
    the constituent ``(start_node, end_node, kind)`` rows at every pair
    where the processor's own ``edge_kind`` was emitted. Idempotent.
    Returns the total number of rows deleted.
    """
    suppressor_procs = [
        p for p in wave_processors if getattr(p, "suppresses", frozenset())
    ]
    if not suppressor_procs:
        return 0

    con = duckdb.connect(str(db_path), read_only=False)
    try:
        before = con.execute("SELECT COUNT(*) FROM edge").fetchone()[0]
        for proc in suppressor_procs:
            suppressed = list(proc.suppresses)
            if not suppressed:
                continue
            con.execute(
                """
                DELETE FROM edge
                WHERE kind = ANY($1)
                  AND (start_node, end_node) IN (
                      SELECT start_node, end_node FROM edge WHERE kind = $2
                  )
                """,
                [suppressed, proc.edge_kind],
            )
        after = con.execute("SELECT COUNT(*) FROM edge").fetchone()[0]
        con.execute("CHECKPOINT")
        return before - after
    finally:
        con.close()


def _create_empty_edge_table(scratch_path: Path) -> None:
    """Create an empty ``edge`` table + indexes so workers' RO queries return []."""
    con = duckdb.connect(str(scratch_path), read_only=False)
    try:
        con.execute(
            """
            CREATE TABLE edge (
                start_node     VARCHAR NOT NULL,
                end_node       VARCHAR NOT NULL,
                kind           VARCHAR NOT NULL,
                account_id     VARCHAR NOT NULL,
                is_traversable BOOLEAN NOT NULL,
                properties     JSON
            )
            """
        )
        for ddl in _EDGE_TABLE_INDEXES:
            con.execute(ddl.replace("IF NOT EXISTS ", ""))
        con.execute("CHECKPOINT")
    finally:
        con.close()


def _count_non_empty_lines(shards: list[Path]) -> int:
    """Pre-scan shards to count non-empty NDJSON lines (for the sanity check)."""
    total_bytes = sum(shard.stat().st_size for shard in shards)
    expected = 0
    bar = tqdm(
        total=total_bytes,
        desc="Pre-scan edge shards",
        unit="B",
        unit_scale=True,
        unit_divisor=1024,
        leave=False,
    )
    with logging_redirect_tqdm(), bar:
        for shard in shards:
            with shard.open(encoding="utf-8") as f:
                for line in f:
                    bar.update(len(line))
                    if line.strip():
                        expected += 1
    return expected


def _bulk_load_sql(*, create_table: bool) -> str:
    """SQL for the DuckDB read_json ingest. ``end`` is a reserved word."""
    prefix = "CREATE TABLE edge AS" if create_table else "INSERT INTO edge"
    return f"""
        {prefix}
        SELECT
            json_extract_string("start", '$.value') AS start_node,
            json_extract_string("end",   '$.value') AS end_node,
            kind                                    AS kind,
            regexp_extract(filename, '([0-9]{{12}})', 1) AS account_id,
            COALESCE(
                json_extract_string(properties, '$.is_traversable') = 'true',
                FALSE
            ) AS is_traversable,
            properties                              AS properties
        FROM read_json(
            ?,
            format='newline_delimited',
            columns={{
                'kind': 'VARCHAR',
                'start': 'JSON',
                'end': 'JSON',
                'properties': 'JSON'
            }},
            filename=true,
            ignore_errors=true
        )
        WHERE json_extract_string("end",   '$.value') IS NOT NULL
          AND json_extract_string("start", '$.value') IS NOT NULL
          AND kind IS NOT NULL
    """


def _log_malformed_lines(
    shards: list[Path],
    expected_lines: int,
    parsed_lines: int,
) -> None:
    """Fall back to Python scan to identify malformed NDJSON lines."""
    diff = expected_lines - parsed_lines
    logger.error(
        "DuckDB silently skipped %d malformed line(s) during NDJSON "
        "bulk-load (expected=%d, parsed=%d). Falling back to Python "
        "scan to identify; these should never exist in production "
        "output and indicate an upstream writer bug:",
        diff, expected_lines, parsed_lines,
    )
    for shard in shards:
        with shard.open(encoding="utf-8") as f:
            for lineno, raw in enumerate(f, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                except json.JSONDecodeError as e:
                    logger.error(
                        "  malformed line %s:%d — %s — %s",
                        shard.name, lineno, e, line[:200],
                    )
