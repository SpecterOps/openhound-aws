import importlib.metadata
import logging
import os
import runpy
import subprocess
import sys
from pathlib import Path

import dlt
import duckdb
import pytest
from openhound.main import app
from typer.testing import CliRunner

import openhound_aws.main as aws_main
import openhound_aws.source as source_module
from openhound_aws.auth import CollectionAuthenticationError


@pytest.fixture(params=["installed", "substituted", "missing"])
def collector_version(request, monkeypatch):
    if request.param == "installed":
        return importlib.metadata.version("openhound-aws")

    def version(distribution):
        assert distribution == "openhound-aws"
        if request.param == "missing":
            raise importlib.metadata.PackageNotFoundError(distribution)
        return "9.8.7"

    monkeypatch.setattr(importlib.metadata, "version", version)
    return "unknown" if request.param == "missing" else "9.8.7"


def test_collect_logs_version_before_authentication(
    collector_version, monkeypatch, caplog, tmp_path
):
    def fail_source(**kwargs):
        assert f"Starting openhound-aws {collector_version} (collect)" in caplog.text
        raise CollectionAuthenticationError("offline authentication failure")

    monkeypatch.setattr(source_module, "source", fail_source)
    caplog.set_level(logging.INFO)
    handlers = logging.getLogger().handlers[:]

    for invocation in range(2):
        result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path)])

        assert result.exit_code == 1
        assert result.exception.code == 1
        records = [r for r in caplog.records if "Starting openhound-aws" in r.message]
        assert len(records) == invocation + 1
        assert all(r.levelno == logging.INFO for r in records)
    assert "offline authentication failure" in caplog.text
    assert logging.getLogger().handlers == handlers


def test_scheduler_entrypoint_logs_version_before_configuration(
    collector_version, monkeypatch, caplog
):
    def fail_config(self, key):
        assert f"Starting openhound-aws {collector_version} (scheduler)" in caplog.text
        raise KeyError("offline missing configuration")

    monkeypatch.setattr(type(dlt.config), "__getitem__", fail_config)
    caplog.set_level(logging.INFO)
    scheduler = Path(__file__).parents[1] / "src" / "scheduler.py"

    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(scheduler), run_name="__main__")
    assert stopped.value.code == 1
    assert "destination.bloodhoundenterprise.url" in caplog.text

    [record] = [r for r in caplog.records if "Starting openhound-aws" in r.message]
    assert record.levelno == logging.INFO


@pytest.mark.parametrize("operation", ["preprocess", "convert"])
def test_processing_logs_version_before_work(
    operation, collector_version, monkeypatch, caplog, tmp_path
):
    def fail_work(*args, **kwargs):
        assert (
            f"Starting openhound-aws {collector_version} ({operation})" in caplog.text
        )
        raise RuntimeError("offline work stopped")

    monkeypatch.setattr(aws_main, "materialize_empty_resource_schemas", fail_work)
    monkeypatch.setattr(source_module, "source", fail_work)
    caplog.set_level(logging.INFO)
    lookup = tmp_path / "lookup.duckdb"
    with duckdb.connect(str(lookup)):
        pass
    args = [operation, "aws", str(tmp_path)]
    if operation == "convert":
        args += [str(tmp_path / "graph"), "--lookup-file", str(lookup)]
    else:
        args += [str(lookup)]

    result = CliRunner().invoke(app, args)

    assert result.exit_code == 1
    assert f"AWS {operation} failed" in caplog.text
    [record] = [r for r in caplog.records if "Starting openhound-aws" in r.message]
    assert record.levelno == logging.INFO


@pytest.mark.parametrize("entrypoint", ["module", "source", "scheduler"])
@pytest.mark.parametrize("level", ["INFO", "WARNING"])
def test_fresh_process_entrypoint_logging(entrypoint, level, tmp_path):
    """Exercise supported logging initialization without pytest's capture handlers."""
    repo = Path(__file__).parents[1]
    if entrypoint == "scheduler":
        script = f"""
import dlt
import openhound.scheduler.service as service
class OfflineService:
    def __init__(self, **kwargs):
        pass
    def start(self):
        pass
service.Service = OfflineService
dlt.config['destination.bloodhoundenterprise.url'] = 'https://example.invalid'
dlt.config['destination.bloodhoundenterprise.collector_name'] = 'aws'
dlt.secrets['destination.bloodhoundenterprise.token_key'] = 'offline-placeholder'
dlt.secrets['destination.bloodhoundenterprise.token_id'] = 'offline-placeholder'
import runpy
runpy.run_path({str(repo / "src/scheduler.py")!r}, run_name='__main__')
"""
        operation = "scheduler"
    else:
        entry = (
            "runpy.run_module('openhound', run_name='__main__')"
            if entrypoint == "module"
            else f"runpy.run_path({str(repo / 'src/main.py')!r}, run_name='__main__')"
        )
        script = f"""
import runpy
import sys
import openhound_aws.source as source
from openhound_aws.auth import CollectionAuthenticationError
def fail_source(**kwargs):
    raise CollectionAuthenticationError('offline authentication failure')
source.source = fail_source
sys.argv = ['openhound', 'collect', 'aws', {str(tmp_path / "raw")!r}]
{entry}
"""
        operation = "collect"
    env = dict(os.environ)
    env.update(
        RUNTIME__LOG_PATH=str(tmp_path / "logs"),
        RUNTIME__LOG_LEVEL=level,
        RUNTIME__DLTHUB_TELEMETRY="false",
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == (0 if entrypoint == "scheduler" else 1), result.stderr
    log_path = tmp_path / "logs" / "openhound.log"
    # The file handler opens the log when it first writes a record.
    expect_log_file = entrypoint != "scheduler" or level == "INFO"
    logs = log_path.read_text() if expect_log_file or log_path.exists() else ""
    version = importlib.metadata.version("openhound-aws")
    expected = f"Starting openhound-aws {version} ({operation})"
    assert logs.count(expected) == (1 if level == "INFO" else 0)
