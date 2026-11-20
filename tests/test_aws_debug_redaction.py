import os
import subprocess
import sys
from pathlib import Path


def test_real_cli_debug_log_redacts_signed_sts_credentials(tmp_path):
    """One signed offline STS request via installed CLI; no AWS calls/retries."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("AWS_", "SOURCES__", "DESTINATION__", "RUNTIME__"))
    }
    config = tmp_path / "config"
    config.write_text(
        "[profile offline]\n"
        "bloodhound_collect = true\n"
        "region = us-east-1\n"
        "aws_access_key_id = SYNTHETIC_ACCESS_KEY_SENTINEL\n"
        "aws_secret_access_key = SYNTHETIC_SECRET_KEY_SENTINEL\n"
        "aws_session_token = SYNTHETIC_SESSION_TOKEN_SENTINEL\n"
    )
    (tmp_path / "sitecustomize.py").write_text("""
from botocore.exceptions import EndpointConnectionError
from botocore.httpsession import URLLib3Session

def offline_send(self, request):
    raise EndpointConnectionError(endpoint_url="http://127.0.0.1:9")

URLLib3Session.send = offline_send
""")
    env.update(
        HOME=str(tmp_path),
        PYTHONPATH=str(tmp_path),
        DLT_DATA_DIR=str(tmp_path / "dlt"),
        AWS_EC2_METADATA_DISABLED="true",
        RUNTIME__DLTHUB_TELEMETRY="false",
        RUNTIME__LOG_PATH=str(tmp_path / "logs"),
        RUNTIME__LOG_LEVEL="DEBUG",
        SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE=str(config),
        SOURCES__AWS__CREDENTIALS__ENDPOINT_URL="http://127.0.0.1:9",
        SOURCES__AWS__MAX_ATTEMPTS="0",
    )
    result = subprocess.run(
        [
            str(Path(sys.executable).parent / "openhound"),
            "collect",
            "aws",
            str(tmp_path / "raw"),
            "--progress",
            "log",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    logs = "\n".join(p.read_text() for p in (tmp_path / "logs").rglob("*.log"))
    assert result.returncode == 1
    assert "AWS collect failed" in logs
    assert "EndpointConnectionError" in logs
    assert "Traceback" not in result.stdout + result.stderr
    for value in (
        "SYNTHETIC_SESSION_TOKEN_SENTINEL",
        "SYNTHETIC_ACCESS_KEY_SENTINEL",
        "SYNTHETIC_SECRET_KEY_SENTINEL",
    ):
        assert value not in logs + result.stdout + result.stderr


def test_command_keeps_safe_diagnostics_with_sdk_handlers(caplog):
    """Explicit SDK child levels/handlers must not bypass safe diagnostics."""
    import io
    import logging

    import click
    import pytest

    from openhound_aws.errors import command_boundary

    sdk_output = io.StringIO()
    handler = logging.StreamHandler(sdk_output)
    namespaces = ("boto3", "botocore", "s3transfer", "urllib3")
    sdk_loggers = [logging.getLogger(name + ".offline") for name in namespaces]
    # Restore the specific logging configuration changed by the command so
    # other tests do not inherit this probe's explicit SDK levels/handlers.
    restore_levels = {}

    def remember(logger):
        restore_levels[logger] = logger.level
        for child in logger.getChildren():
            remember(child)

    for name in namespaces:
        remember(logging.getLogger(name))
    for sdk_logger in sdk_loggers:
        sdk_logger.setLevel(logging.DEBUG)
        sdk_logger.addHandler(handler)

    logger = logging.getLogger("openhound_aws.offline")
    error = RuntimeError("SYNTHETIC_EXCEPTION_PAYLOAD")

    def run():
        for sdk_logger in sdk_loggers:
            for level in (
                logging.DEBUG,
                logging.INFO,
                logging.WARNING,
                logging.ERROR,
                logging.CRITICAL,
            ):
                sdk_logger.log(level, "SYNTHETIC_SDK_PAYLOAD")
            # New SDK modules can be imported lazily during collection.
            logging.getLogger(sdk_logger.name + ".lazy").debug("SYNTHETIC_SDK_PAYLOAD")
        logger.debug("Safe collector diagnostics remain enabled")
        raise error

    try:
        with (
            caplog.at_level(logging.DEBUG),
            pytest.raises(click.exceptions.Exit) as caught,
        ):
            command_boundary("collect", run)()
        assert caught.value.exit_code == 1
        assert caught.value.__context__ is error
        assert "Safe collector diagnostics remain enabled" in caplog.text
        assert "AWS collect failed" in caplog.text
        assert "AWS collect diagnostic: RuntimeError at " in caplog.text
        assert "test_aws_debug_redaction.py:run:" in caplog.text
        assert "SYNTHETIC_SDK_PAYLOAD" not in caplog.text + sdk_output.getvalue()
        assert "SYNTHETIC_EXCEPTION_PAYLOAD" not in caplog.text + sdk_output.getvalue()
    finally:
        for sdk_logger in sdk_loggers:
            sdk_logger.removeHandler(handler)
        for sdk_logger, level in restore_levels.items():
            sdk_logger.setLevel(level)
        handler.close()
