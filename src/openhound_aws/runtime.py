"""Runtime diagnostics shared by collector commands and the scheduler."""

import logging
from importlib import metadata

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
    # Each envelope contains fully serialized edge dictionaries. The destination
    # reads 1,000 envelopes at once, so a small host uses one edge per envelope.
    dlt.config["sources.opengraph.batch_size"] = max(
        1, min(150, available // 4_000_000_000)
    )
    dlt.config["data_writer.buffer_max_items"] = 1
    dlt.config["data_writer.file_max_items"] = 10000
    dlt.config["data_writer.file_max_bytes"] = 32 * 1024**2
    dlt.config["data_writer.disable_compression"] = True
