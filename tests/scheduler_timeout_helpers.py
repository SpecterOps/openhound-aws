"""Local baseline reproduction; expected failures are asserted, never repaired.

Run all cases with a fresh absolute artifact directory:

    uv sync --frozen --group dev
    OHAWS_REPRO_ARTIFACTS=/absolute/archive/path uv run --no-sync pytest \
        tests/test_scheduler_timeouts.py -q

Without OHAWS_REPRO_ARTIFACTS pytest's temporary folder holds evidence. Actual
OpenHound formatters capture text/JSON per process. Sideband events retain
emission nanoseconds, PIDs, requests and yields. Two synthetic accounts and
me-south-1 seed accounts, regions, EC2, StackSets and (shutdown case) KMS; other
service groups are disabled. The source, callback, authentication, scheduler,
child, DLT, preprocessing, conversion and completion handler remain real. The
fixed scheduler output root is remapped into each case directory. No installed
framework code is edited. The helper module documents spawn initialization.

Passing does not authorize OHAWS-72 or diagnose a production network/firewall.
"""

import gzip
import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import psutil
import pytest


def stop_process_group(group_id: int) -> None:
    """Reap fixture descendants without requiring process-group signal permission."""
    members = []
    for process in psutil.process_iter():
        try:
            if os.getpgid(process.pid) == group_id:
                members.append(process)
        except (ProcessLookupError, psutil.NoSuchProcess):
            continue
    for process in members:
        try:
            process.kill()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(members, timeout=5)
    assert not [p.pid for p in alive if p.status() != psutil.STATUS_ZOMBIE], (
        "Fixture processes survived cleanup"
    )


def run_scheduler_case(
    case: str,
    tmp_path: Path,
    *,
    run_name: str | None = None,
    settings: dict[str, str] | None = None,
):
    archive = os.environ.get("OHAWS_REPRO_ARTIFACTS")
    directory = run_name or case
    root = Path(archive) / directory if archive else tmp_path / directory
    root.mkdir(parents=True, exist_ok=False)
    config = root / "aws-config"
    config.write_text(
        "\n".join(
            f"[profile fixture-{i}]\nregion = me-south-1\nbloodhound_collect = true\n"
            f"aws_access_key_id = {account}\naws_secret_access_key = fixture\n"
            for i, account in enumerate(("111111111111", "222222222222"))
        )
    )
    (root / "empty-credentials").touch()
    env = {
        key: os.environ[key]
        for key in ("PATH", "LANG", "SYSTEMROOT")
        if key in os.environ
    }
    env.update(
        {
            "OHAWS_REPRO_COLLECTOR_VERSION": importlib.metadata.version(
                "openhound-aws"
            ),
            "OHAWS_REPRO_ROOT": str(root),
            "OHAWS_REPRO_CASE": case,
            "HOME": str(root),
            "DLT_DATA_DIR": str(root / "dlt"),
            "DLT_PROJECT_DIR": str(root),
            "RUNTIME__LOG_PATH": str(root / "framework-logs"),
            "RUNTIME__DLTHUB_TELEMETRY": "false",
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_CONFIG_FILE": str(config),
            "AWS_SHARED_CREDENTIALS_FILE": str(root / "empty-credentials"),
            "SOURCES__SOURCE__AWS__CREDENTIALS__AWS_CONFIG_FILE": str(config),
            "SOURCES__SOURCE__AWS__CREDENTIALS__CREDENTIALS_FILE": str(
                root / "empty-credentials"
            ),
            "SOURCES__SOURCE__AWS__MAX_ATTEMPTS": "1",
            "SOURCES__SOURCE__AWS__CONNECT_TIMEOUT": "1",
            "SOURCES__SOURCE__AWS__READ_TIMEOUT": "1",
            "SOURCES__SOURCE__AWS__BUCKET_POLICY__INCLUDE": "false",
            "EXTRACT__WORKERS": "8",
            "DATA_WRITER__BUFFER_MAX_ITEMS": "1",
            "DATA_WRITER__FILE_MAX_ITEMS": "1",
            "NO_PROXY": "*",
        }
    )
    env.update(settings or {})
    helper = Path(__file__).with_name("scheduler_timeout_fixture.py")
    command = [sys.executable, str(helper)]
    with (root / "console.log").open("w") as console:
        process = subprocess.Popen(
            command,
            cwd=root,
            env=env,
            stdout=console,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = process.wait(timeout=100)
        except subprocess.TimeoutExpired:
            stop_process_group(process.pid)
            process.wait()
            pytest.fail(f"Outer watchdog expired; evidence: {root}")
        finally:
            try:
                stop_process_group(process.pid)
            except ProcessLookupError:
                pass
    events = sorted(
        (
            json.loads(line)
            for path in root.glob("events-*.jsonl")
            for line in path.read_text().splitlines()
        ),
        key=lambda row: row["time_ns"],
    )
    records = [
        json.loads(line)
        for path in root.glob("process-*.jsonl")
        for line in path.read_text().splitlines()
    ]
    files: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            item: dict[str, Any] = {
                "path": str(path.relative_to(root)),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            if path.suffix == ".gz":
                try:
                    item["content"] = gzip.decompress(data).decode()
                except (OSError, UnicodeDecodeError):
                    pass
            files.append(item)
    repo = Path(
        os.environ.get("OHAWS_REPRO_REPO", Path(__file__).resolve().parents[1])
    ).resolve()
    manifest = {
        "case": case,
        "command": command,
        "exit_code": code,
        "source_revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip(),
        "lock_sha256": hashlib.sha256((repo / "uv.lock").read_bytes()).hexdigest(),
        "fixture_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
        "runtime": [row for row in events if row["kind"] == "runtime"],
        "files": files,
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2))
    assert code == 0, (root / "console.log").read_text()[-12000:]
    outcomes = (
        json.loads((root / "outcomes.json").read_text())
        if (root / "outcomes.json").exists()
        else []
    )
    return root, outcomes, events, records
