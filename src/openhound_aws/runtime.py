"""Runtime diagnostics shared by collector commands and the scheduler."""

import logging
from importlib import import_module, metadata

import dlt

from openhound_aws import preproc_compat

logger = logging.getLogger(__name__)


def log_startup(operation: str) -> None:
    """Identify the running collector without requiring a source checkout."""
    try:
        version = metadata.version("openhound-aws")
    except metadata.PackageNotFoundError:
        version = "unknown"
    logger.info("Starting openhound-aws %s (%s)", version, operation)


INGEST_EDGES_PER_REQUEST = 10_000


def configure_conversion_memory() -> None:
    """Bound nested graph envelopes, writer buffers and destination load jobs."""
    available, _ = preproc_compat._available_resources()
    # OpenHound binds this explicit row count when it creates its JSON reader;
    # edge envelope sizing alone does not bound nested collected resource pages.
    graph_source = import_module("openhound.sources.opengraph.source")
    graph_source.READ_JSONL_PAGE_SIZE = max(  # type: ignore[attr-defined]
        1, min(64, available // 4_000_000_000)
    )
    # Each envelope contains fully serialized edge dictionaries; bound it by host
    # memory, at most the framework default of 150.
    envelope_edges = max(1, min(150, available // 4_000_000_000))
    dlt.config["sources.opengraph.batch_size"] = envelope_edges
    preproc_compat.configure_file_buffers()
    # DLT hands a custom destination one *line* of the load file per call, so the
    # writer buffer decides the ingest request size. With the collection-stage
    # value of one item per line, every BloodHound ingest request carried a single
    # envelope, tens of thousands of requests per graph. BloodHound queues each
    # request as one pipeline task with fixed overhead, so fewer, larger requests
    # ingest faster: buffer enough envelopes per line for INGEST_EDGES_PER_REQUEST
    # edges (about 25 MB of JSON, gzip-compressed on the wire).
    dlt.config["data_writer.buffer_max_items"] = max(
        1, INGEST_EDGES_PER_REQUEST // envelope_edges
    )
