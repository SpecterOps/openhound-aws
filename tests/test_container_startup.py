"""Regression checks for the environment shared by the container entrypoints."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_container_python_startup_and_children():
    site_packages = next(Path(sys.prefix).glob('lib/python*/site-packages'))
    env = {**os.environ, 'PYTHONPATH': os.pathsep.join((str(ROOT / 'src'), str(site_packages)))}
    code = '''import importlib.metadata as metadata, subprocess, sys
import orjson, meteorjson
assert orjson is meteorjson
try:
    metadata.distribution("orjson")
except metadata.PackageNotFoundError:
    pass
else:
    raise AssertionError("upstream orjson is installed")
subprocess.run([sys.executable, "-c", "import orjson, meteorjson; assert orjson is meteorjson"], check=True)
'''
    subprocess.run([sys._base_executable, '-c', code], env=env, check=True)


def test_container_entrypoints_start_offline(tmp_path):
    site_packages = next(Path(sys.prefix).glob('lib/python*/site-packages'))
    env = {**os.environ, 'PYTHONPATH': os.pathsep.join((str(ROOT / 'src'), str(site_packages)))}
    # Run the same entrypoint targets after checking the interpreter's startup state.
    prelude = ('import importlib.metadata as m, runpy, sys; '
               'import orjson, meteorjson; assert orjson is meteorjson; '
               'assert not list(m.distributions(name="orjson")); ')
    cli = subprocess.run(
        [sys._base_executable, '-c', prelude +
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
        [sys._base_executable, '-c', scheduler_script],
        env={**env, 'HOME': str(tmp_path)}, cwd=ROOT,
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert scheduler.returncode == 0, scheduler.stderr
    assert 'Service.start reached' in scheduler.stdout
