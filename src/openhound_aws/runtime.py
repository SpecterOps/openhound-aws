"""Runtime diagnostics shared by collector commands and the scheduler."""

import logging
from importlib import metadata

logger = logging.getLogger(__name__)


def log_startup(operation: str) -> None:
    """Identify the running collector without requiring a source checkout."""
    try:
        version = metadata.version("openhound-aws")
    except metadata.PackageNotFoundError:
        version = "unknown"
    logger.info("Starting openhound-aws %s (%s)", version, operation)
