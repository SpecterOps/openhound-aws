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


def configure_conversion_memory() -> None:
    """Bound nested graph envelopes, writer buffers and destination load jobs."""
    available, _ = preproc_compat._available_resources()
    # OpenHound binds this explicit row count when it creates its JSON reader;
    # edge envelope sizing alone does not bound nested collected resource pages.
    graph_source = import_module("openhound.sources.opengraph.source")
    graph_source.READ_JSONL_PAGE_SIZE = max(  # type: ignore[attr-defined]
        1, min(64, available // 4_000_000_000)
    )
    # Each envelope contains fully serialized edge dictionaries. The destination
    # reads 1,000 envelopes at once, so a small host uses one edge per envelope.
    dlt.config["sources.opengraph.batch_size"] = max(
        1, min(150, available // 4_000_000_000)
    )
    preproc_compat.configure_file_buffers()
