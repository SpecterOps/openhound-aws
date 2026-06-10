"""Recursive directory-based ingestion for pre-fetched AWS data JSON.

Each AWS-data ``TypedDict`` (see :mod:`awshound.core.models.types`) has a unique
top-level key, so this module classifies any ``*.json`` file by its content
rather than its name and routes it to the matching ``AccountDataStore.add_*``
method. The result: a single ``--input-dir`` flag accepts any layout —
``--save-raw`` output, ``org/<account>/<service>.json``, custom collector
pipelines — without the caller having to enumerate per-service flags.
"""

from __future__ import annotations

import logging
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import orjson
from tqdm.auto import tqdm
from tqdm.contrib.logging import logging_redirect_tqdm

from awshound.core.models.account_data import AccountDataStore
from awshound.core.models.s3_filter import S3FilterConfig

logger = logging.getLogger(__name__)

# Set AWSHOUND_INGEST_TRACE=1 to emit a per-file ingest ledger: every file found
# on disk but not selected for ingest, every file skipped (with reason), and a
# discovered-vs-accounted reconciliation. For troubleshooting "not all files
# were read" — pinpoints whether files are lost at discovery or at classification.
_TRACE_ENV = "AWSHOUND_INGEST_TRACE"


def ingest_trace_enabled() -> bool:
    """True when ``AWSHOUND_INGEST_TRACE`` is set to a non-empty value."""
    return bool(os.environ.get(_TRACE_ENV))

# Each entry maps a distinctive top-level key in a parsed JSON file to the
# service name that owns it. Order matters only when a file could legally
# carry multiple of these keys — none currently do.
_SERVICE_DISCRIMINATORS: list[tuple[str, str]] = [
    ("SCPPolicies", "organizations"),
    ("RCPPolicies", "organizations"),
    ("Organization", "organizations"),
    ("RoleDetailList", "iam"),
    ("UserDetailList", "iam"),
    ("GroupDetailList", "iam"),
    ("Buckets", "s3"),
    ("Keys", "kms"),
    ("Functions", "lambda"),
    ("Parameters", "ssm"),
    ("ManagedInstances", "ssm"),
    ("Clusters", "eks"),
    ("NodeGroups", "eks"),
    ("AccessEntries", "eks"),
    ("PodIdentityAssociations", "eks"),
    ("Stacks", "cloudformation"),
    ("Instances", "ec2"),
]

# Service-name → store method, for services whose store method takes only
# the raw data payload. IAM, organizations, and S3 are handled inline by
# :func:`_ingest_one_file` because they need bespoke wiring (ARN extraction,
# org-data ingestion path, S3 filter).
_SERVICE_STORE_METHODS: dict[str, str] = {
    "ec2": "add_ec2_data",
    "kms": "add_kms_data",
    "ssm": "add_ssm_data",
    "lambda": "add_lambda_data",
    "cloudformation": "add_cloudformation_data",
    "eks": "add_eks_data",
}


def _classify_input_data(data: object) -> str | None:
    """Return the service name for a parsed JSON payload, or ``None`` if no
    top-level key matches a known service shape."""
    if not isinstance(data, dict):
        return None
    for key, service in _SERVICE_DISCRIMINATORS:
        if key in data:
            return service
    return None


def _ingest_one_file(
    path: Path,
    store: AccountDataStore,
    s3_filter: S3FilterConfig,
) -> str | None:
    """Load, classify, and ingest a single JSON file. Returns the service
    name on success, or ``None`` if the file's shape isn't recognised (a
    legitimate non-data file, e.g. a stray ``readme.json``).

    Raises on read or parse failure: a file that was collected but can't be
    opened or parsed is a real error (disk, permissions, truncation), not a
    silent skip. Swallowing it here let half-failed runs masquerade as
    successes. Let it propagate so the caller fails loudly.

    Thread-safe: every ``store.add_*`` method serialises through
    ``AccountDataStore._db_lock``.
    """
    # orjson parses raw UTF-8 bytes ~3-4x faster than stdlib json.load — input
    # parsing dominates per-file ingest CPU (~75% on big GAAD files). It raises
    # orjson.JSONDecodeError (a ValueError subclass) on bad JSON; OSError on a
    # read failure. Both propagate.
    data = orjson.loads(path.read_bytes())

    service = _classify_input_data(data)
    if service is None:
        logger.warning("Skipping %s: unrecognised top-level keys", path)
        return None

    if service == "iam":
        store.add_from_auth_details(data)
    elif service == "organizations":
        store.add_organization_data(data)
    elif service == "s3":
        store.add_s3_data(data, s3_filter=s3_filter)
    else:
        getattr(store, _SERVICE_STORE_METHODS[service])(data)

    return service


def ingest_directory(
    input_dir: Path,
    store: AccountDataStore,
    s3_filter: S3FilterConfig,
    *,
    max_workers: int = 1,
) -> None:
    """Recursively walk ``input_dir`` for ``*.json`` files and ingest each
    into ``store`` based on its content.

    Filenames are ignored — classification uses top-level keys, so any
    layout works (flat ``--save-raw`` output, ``org/<account>/`` trees,
    custom collector pipelines). When ``max_workers > 1`` files are parsed
    in parallel via a thread pool; the store's internal lock still
    serialises DuckDB writes, but JSON parsing overlaps.
    """
    files = sorted(p for p in input_dir.rglob("*.json") if p.is_file())

    if ingest_trace_enabled():
        # Discovery-side ledger: surface files present on disk that the
        # ``*.json`` glob did NOT select (wrong extension/case like ``.JSON``,
        # ``.json.gz``, etc.) — the most common cause of "not all files read".
        on_disk = {p for p in input_dir.rglob("*") if p.is_file()}
        not_selected = sorted(on_disk - set(files))
        logger.info(
            "INGEST TRACE: %d file(s) on disk under %s, %d selected for ingest",
            len(on_disk), input_dir, len(files),
        )
        for p in not_selected:
            logger.warning("INGEST TRACE: on disk but NOT selected (not '*.json'): %s", p)

    if not files:
        logger.warning("No JSON files found under %s", input_dir)
        return

    effective_workers = max(1, min(max_workers, len(files)))
    # Subprocess sharding escapes the GIL (the per-file ingest is CPU-bound) and
    # only pays off on a persistent store (shards are real files the parent
    # merges) with enough files to amortise process startup.
    persistent = str(store._store.path) != ":memory:"
    if persistent and effective_workers > 1 and len(files) > effective_workers:
        from awshound.core.ingestion.parallel_ingest import ingest_directory_parallel

        counts, skipped = ingest_directory_parallel(files, store, s3_filter, effective_workers)
    else:
        counts, skipped = _ingest_in_process(files, store, s3_filter, effective_workers)

    summary = ", ".join(f"{n} {svc}" for svc, n in sorted(counts.items()))
    logger.info("Ingested: %s (skipped %d)", summary or "nothing", skipped)

    if ingest_trace_enabled():
        # Accounting-side ledger: every selected file must end up ingested or
        # skipped (unrecognised shape). A gap means files were assigned but never
        # processed — a structural loss (e.g. a partition/worker bug), distinct
        # from the now-loud read failures.
        ingested = sum(counts.values())
        accounted = ingested + skipped
        logger.info(
            "INGEST TRACE: selected=%d ingested=%d skipped=%d accounted=%d",
            len(files), ingested, skipped, accounted,
        )
        if accounted != len(files):
            logger.error(
                "INGEST TRACE: %d selected file(s) UNACCOUNTED FOR "
                "(assigned but neither ingested nor skipped)",
                len(files) - accounted,
            )


def _ingest_in_process(
    files: list[Path],
    store: AccountDataStore,
    s3_filter: S3FilterConfig,
    workers: int,
) -> tuple[dict[str, int], int]:
    """Ingest *files* in this process (thread pool overlaps JSON parse with the
    GIL-releasing DuckDB writes). Returns ``(counts_by_service, skipped)``."""
    counts: dict[str, int] = {}
    skipped = 0

    def _record(service: str | None) -> None:
        nonlocal skipped
        if service is None:
            skipped += 1
        else:
            counts[service] = counts.get(service, 0) + 1

    logger.info("Ingesting %d file(s) in-process (workers=%d)", len(files), workers)
    bar = tqdm(total=len(files), desc="Ingest", unit="file", leave=False)
    with logging_redirect_tqdm(), bar:
        if workers == 1:
            for path in files:
                _record(_ingest_one_file(path, store, s3_filter))
                bar.update(1)
        else:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {
                    executor.submit(_ingest_one_file, path, store, s3_filter): path
                    for path in files
                }
                for fut in as_completed(futures):
                    # fut.result() re-raises any ingest failure: a collected file
                    # that can't be read/parsed/written aborts the run loudly
                    # rather than being silently counted as skipped.
                    _record(fut.result())
                    bar.update(1)
    return counts, skipped
