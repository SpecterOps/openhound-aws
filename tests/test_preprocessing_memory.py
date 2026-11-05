"""Offline preprocessing pressure regression, with independent process RSS peaks."""

import gzip
import json
import os
import resource
import subprocess
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest


def _write_collection(root: Path, size: int) -> None:
    def write(name: str, rows: Iterable[dict[str, Any]]) -> None:
        folder = root / name
        folder.mkdir(parents=True)
        with gzip.open(folder / "synthetic.jsonl.gz", "wt") as stream:
            for row in rows:
                stream.write(json.dumps(row) + "\n")

    accounts = ["123456789012", "210987654321"]
    write("accounts", ({"account_id": account} for account in accounts))
    write(
        "users",
        (
            {
                "arn": f"arn:aws:iam::{accounts[i % 2]}:user/u{i}",
                "account_id": accounts[i % 2],
                "user_name": f"u{i}",
                "user_id": f"AIDA{i}",
                "path": "/",
                "group_list": [],
                "tags": [],
                "user_policy_list": [],
            }
            for i in range(size)
        ),
    )
    write(
        "inline_policies",
        (
            {
                "entity_type": "User",
                "entity_name": f"u{i}",
                "entity_id": f"AIDA{i}",
                "entity_arn": f"arn:aws:iam::{accounts[i % 2]}:user/u{i}",
                "policy_name": "synthetic",
                "account_id": accounts[i % 2],
                "policy_document": {
                    "Statement": [
                        {
                            "Sid": f"S{j}",
                            "Effect": "Allow",
                            "Action": "lambda:InvokeFunction",
                            "Resource": "*",
                        }
                        for j in range(32)
                    ]
                    + [
                        {
                            "Effect": "Deny",
                            "Action": "lambda:InvokeFunction",
                            "Resource": "*:function:blocked",
                        }
                    ]
                },
            }
            for i in range(size)
        ),
    )
    write(
        "resources_with_identities",
        (
            {
                "arn": f"arn:aws:lambda:{['us-east-1', 'us-west-2'][i % 2]}:{accounts[i % 2]}:function:{'blocked' if i == 2 else f'f{i}'}",
                "owning_account_id": accounts[i % 2],
                "region": ["us-east-1", "us-west-2"][i % 2],
                "resource_type": "lambda:function",
                "service": "lambda",
                "properties": [],
            }
            for i in range(size * 2)
        ),
    )

    write(
        "resource_policies",
        (
            {
                "resource_type": "lambda:function",
                "resource_arn": (
                    f"arn:aws:lambda:{['us-east-1', 'us-west-2'][i % 2]}:"
                    f"{accounts[i % 2]}:function:"
                    f"{'blocked' if i == 2 else f'f{i}'}"
                ),
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "lambda:DeleteFunction",
                            "Resource": "*",
                        }
                    ],
                },
            }
            for i in range(size * 2)
        ),
    )


def _run_child(root: Path, size: int, limit: str) -> None:
    import duckdb
    from openhound.core.progress import Progress

    from openhound_aws.main import app

    _write_collection(root / "input", size)
    os.environ["DLT_DATA_DIR"] = str(root / "dlt")
    connect = duckdb.connect

    def limited_connect(*args, **kwargs):
        kwargs["config"] = {"memory_limit": limit, "threads": "2"}
        return connect(*args, **kwargs)

    duckdb.connect = limited_connect
    stop = threading.Event()
    peak_spill = 0

    def sample_spill() -> None:
        nonlocal peak_spill
        while not stop.wait(0.01):
            size_on_disk = 0
            for path in root.glob("lookup.duckdb.tmp/*"):
                try:
                    size_on_disk += path.stat().st_size
                except FileNotFoundError:
                    pass
            peak_spill = max(peak_spill, size_on_disk)

    sampler = threading.Thread(target=sample_spill)
    sampler.start()
    started = time.monotonic()
    try:
        app.preprocessor(
            input_path=root / "input",
            output_file=root / "lookup.duckdb",
            progress=Progress.log,
        )
    finally:
        stop.set()
        sampler.join()

    con = connect(str(root / "lookup.duckdb"), read_only=True)
    count = con.execute(
        "SELECT count(*) FROM aws.native_conversion_requests"
    ).fetchone()[0]
    assert count == size * size, count
    # Verify the serialized programs retain both authorization and explicit Deny.
    # Select only two actual resource programs; do not materialize the request set
    # in Python merely to check a representative decision.
    from openhound_aws.native_policy_evaluator import NO_PROGRAM, NativeEvaluator

    principal = con.execute(
        "SELECT principal_programs[1] FROM aws.native_conversion_account_headers WHERE account_id = '123456789012'"
    ).fetchone()[0]
    programs = con.execute(
        """SELECT program FROM aws.native_conversion_resource_batches,
        unnest(resource_programs) AS resources(program)
        WHERE json_extract_string(program, '$.arn') IN (
            'arn:aws:lambda:us-east-1:123456789012:function:f0',
            'arn:aws:lambda:us-east-1:123456789012:function:blocked'
        ) ORDER BY json_extract_string(program, '$.arn')"""
    ).fetchall()
    assert len(programs) == 2
    states, _ = NativeEvaluator([principal], []).evaluate_resource_batch_actions(
        [row[0] for row in programs],
        [0, 0],
        ["lambda:InvokeFunction"] * 2,
        [0, 1],
        [NO_PROGRAM] * 2,
        [NO_PROGRAM] * 2,
        [NO_PROGRAM] * 2,
        [True] * 2,
        [False] * 2,
        [False] * 2,
        [False] * 2,
    )
    assert list(states) == [0, 1]
    # Reaching the final index proves service input and finalization stages ran.
    assert con.execute(
        "SELECT count(*) FROM duckdb_indexes() WHERE index_name = 'role_trusted_services_account_id_idx'"
    ).fetchone() == (1,)
    con.close()
    print(
        json.dumps(
            {
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "seconds": time.monotonic() - started,
                "requests": count,
                "spill_bytes": peak_spill,
            }
        ),
        flush=True,
    )


def test_preprocessing_memory_is_bounded(tmp_path: Path) -> None:
    results = []
    for size in (1000, 2000):
        run = subprocess.run(
            [sys.executable, __file__, str(tmp_path / str(size)), str(size), "512MB"],
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        result = json.loads(run.stdout.splitlines()[-1])
        print(size, result)
        results.append(result)
    assert results[1]["spill_bytes"] > 0
    # Includes Python, DLT, Arrow and native libraries outside DuckDB's buffer limit.
    assert results[1]["peak_kib"] < 800 * 1024
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


@pytest.mark.parametrize("rerun", [False, True])
def test_transformer_error_fails_preprocessing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rerun: bool
) -> None:
    import duckdb
    from openhound.core.progress import Progress

    from openhound_aws import transforms
    from openhound_aws.main import app

    _write_collection(tmp_path / "input", 4)
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    kwargs = {
        "input_path": tmp_path / "input",
        "output_file": tmp_path / "lookup.duckdb",
        "progress": Progress.log,
    }
    if rerun:
        app.preprocessor(**kwargs)
    execute = transforms._execute_sql

    def fail(con, schema, filename, parameters=None):
        if filename == "110_lookup_indexes.sql":
            raise duckdb.OutOfMemoryException("forced transformer failure")
        return execute(con, schema, filename, parameters)

    monkeypatch.setattr(transforms, "_execute_sql", fail)
    with pytest.raises(RuntimeError, match="forced transformer failure"):
        app.preprocessor(**kwargs)


if __name__ == "__main__":
    try:
        _run_child(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
    except Exception:
        print(
            json.dumps(
                {"failed_peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
            ),
            flush=True,
        )
        raise
