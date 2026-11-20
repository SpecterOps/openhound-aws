import logging

import click
import dlt
import typer

# OpenHound ships without py.typed; exempt only these imports.
from openhound.scheduler.service import Service  # type: ignore[import-untyped]

from openhound_aws.errors import OperationalError, command_boundary
from openhound_aws.runtime import enterprise_settings, log_startup

logger = logging.getLogger(__name__)

service = typer.Typer()


def required_setting(key: str, *, secret: bool = False) -> str:
    try:
        value = (dlt.secrets if secret else dlt.config)[key]
    except KeyError as error:
        raise OperationalError(
            f"Missing required setting {key}; set it in TOML or {key.upper().replace('.', '__')}."
        ) from error
    if not isinstance(value, str) or not value.strip():
        raise OperationalError(f"Required setting {key} must be a nonblank string.")
    return value


def start() -> None:
    log_startup("scheduler")

    settings = enterprise_settings()
    collector_name = required_setting("destination.bloodhoundenterprise.collector_name")

    # Start the service
    logger.info("Initializing configured AWS scheduler service")
    svc = Service(
        bhe_uri=settings["url"],
        token_key=settings["token_key"],
        token_id=settings["token_id"],
        collector_name=collector_name,
    )
    svc.start()


start = command_boundary("scheduler", start)

if __name__ == "__main__":
    try:
        start()
    except click.exceptions.Exit as error:
        raise SystemExit(error.exit_code) from None
