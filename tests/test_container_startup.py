"""Regression checks for the environment shared by the container entrypoints."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_container_python_startup_and_children():
    env = {key: value for key, value in os.environ.items() if key != 'PYTHONPATH'}
    code = '''import importlib.metadata as metadata, subprocess, sys
import orjson, meteorjson
import openhound_aws.native_policy_evaluator
from dlt.common import json
assert json.loads(json.dumps({"value": 1})) == {"value": 1}
assert sys.prefix != sys.base_prefix
assert orjson is meteorjson
try:
    metadata.distribution("orjson")
except metadata.PackageNotFoundError:
    pass
else:
    raise AssertionError("upstream orjson is installed")
child = subprocess.check_output([sys.executable, "-c", "import sys, orjson, meteorjson; assert orjson is meteorjson; print(sys.executable); print(sys.prefix)"], text=True)
assert child.splitlines() == [sys.executable, sys.prefix]
'''
    subprocess.run([sys.executable, '-c', code], env=env, check=True)


def test_container_entrypoints_start_offline(tmp_path):
    env = {key: value for key, value in os.environ.items() if key != 'PYTHONPATH'}
    # Run the same entrypoint targets after checking the interpreter's startup state.
    prelude = ('import importlib.metadata as m, runpy, sys; '
               'import orjson, meteorjson; assert orjson is meteorjson; '
               'assert not list(m.distributions(name="orjson")); ')
    cli = subprocess.run(
        [sys.executable, '-c', prelude +
         'sys.argv = ["openhound", "collect", "--help"]; runpy.run_module("openhound", run_name="__main__")'],
        env=env, cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
    )
    assert cli.returncode == 0, cli.stderr
    assert 'aws' in cli.stdout.lower()
    scheduler_script = prelude + '''
import dlt
from openhound.scheduler.service import Service
def offline_start(self):
    assert orjson is meteorjson
    assert not list(m.distributions(name="orjson"))
    print("Service.start reached", flush=True)
Service.start = offline_start
dlt.config["destination.bloodhoundenterprise.url"] = "https://example.invalid"
dlt.config["destination.bloodhoundenterprise.collector_name"] = "aws"
dlt.secrets["destination.bloodhoundenterprise.token_key"] = "offline-placeholder"
dlt.secrets["destination.bloodhoundenterprise.token_id"] = "offline-placeholder"
sys.argv = ["src/scheduler.py"]
runpy.run_path("src/scheduler.py", run_name="__main__")
'''
    scheduler = subprocess.run(
        [sys.executable, '-c', scheduler_script],
        env={**env, 'HOME': str(tmp_path)}, cwd=ROOT,
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert scheduler.returncode == 0, scheduler.stderr
    assert 'Service.start reached' in scheduler.stdout


def test_image_uses_virtualenv_interpreter():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert 'ENTRYPOINT ["/app/.venv/bin/python", "-m", "openhound"]' in dockerfile
    assert 'ENTRYPOINT ["/app/.venv/bin/python", "src/scheduler.py"]' in dockerfile
    assert "PYTHONPATH=" not in dockerfile
