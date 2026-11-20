# OpenHound ships without py.typed; exempt only these imports.
from openhound.main import app  # type: ignore[import-untyped]

import openhound_aws.main  # noqa: F401  # Register the AWS plugin.

if __name__ == "__main__":
    app()
