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


def _write_collection(root: Path, size: int, shape: str = "balanced") -> None:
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
                            **(
                                {"NotAction": "lambda:DeleteFunction"}
                                if shape == "not_action"
                                else {
                                    "Action": "*"
                                    if shape == "broad_action"
                                    else "lambda:InvokeFunction"
                                }
                            ),
                            "Resource": [
                                "arn:aws:lambda:*:*:function:*",
                                f"arn:aws:lambda:*:*:function:unique-{i}-{j}",
                            ]
                            if shape == "selectors"
                            else "*",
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
            for i in range(
                4
                if shape in {"principals", "not_action", "broad_action", "s3"}
                else size * 2
            )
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
                            "Sid": f"R{j}",
                        }
                        for j in range(32 if shape == "resources" else 1)
                    ],
                },
            }
            for i in range(
                4
                if shape in {"principals", "not_action", "broad_action", "s3"}
                else size * 2
            )
        ),
    )

    if shape == "s3":
        write(
            "s3_buckets",
            (
                {
                    "arn": f"arn:aws:s3:::synthetic-{account}",
                    "account_id": account,
                    "bucket": {"name": f"synthetic-{account}"},
                    "region": "us-east-1",
                    "tags_known": False,
                    "tags": [],
                }
                for account in accounts
            ),
        )


def _run_child(root: Path, size: int, limit: str, shape: str = "balanced") -> None:
    import duckdb
    from openhound.core.progress import Progress

    from openhound_aws import preproc_compat, transforms
    from openhound_aws.main import app

    _write_collection(root / "input", size, shape)
    os.environ["DLT_DATA_DIR"] = str(root / "dlt")
    connect = duckdb.connect

    def limited_connect(*args, **kwargs):
        kwargs["config"] = {"memory_limit": limit, "threads": "2"}
        return connect(*args, **kwargs)

    duckdb.connect = limited_connect
    settings = {"memory_limit": limit, "threads": 2}
    configure = getattr(preproc_compat, "configure_preprocessing_memory", None)
    if configure is not None:

        def measured_configure(con):
            configure(con)
            memory, threads = con.execute(
                "SELECT current_setting('memory_limit'), current_setting('threads')"
            ).fetchone()
            settings.update(memory_limit=memory, threads=threads)

        preproc_compat.configure_preprocessing_memory = measured_configure
    # Keep stage timing and spill evidence with the process-level RSS measurement.
    stages: dict[str, dict[str, float | int]] = {}
    active_stage = "ingestion"
    execute = transforms._execute_sql

    def measured_execute(con, schema, filename, parameters=None):
        nonlocal active_stage
        active_stage = filename.split("_", 1)[0]
        metrics = stages.setdefault(
            active_stage, {"seconds": 0.0, "calls": 0, "spill_bytes": 0}
        )
        started = time.monotonic()
        try:
            return execute(con, schema, filename, parameters)
        finally:
            metrics["seconds"] += time.monotonic() - started
            metrics["calls"] += 1

    transforms._execute_sql = measured_execute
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
            if metrics := stages.get(active_stage):
                metrics["spill_bytes"] = max(metrics["spill_bytes"], size_on_disk)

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
    assert count == (
        size * (104 if shape == "not_action" else 106)
        if shape in {"not_action", "broad_action"}
        else size * 2
        if shape in {"principals", "s3"}
        else size * size * 3
        if shape == "selectors"
        else size * size
    ), count
    if shape in {"not_action", "broad_action"}:
        # NotAction must exclude DeleteFunction; wildcard Action must route it.
        assert con.execute(
            "SELECT EXISTS (SELECT 1 FROM aws.native_conversion_requests "
            "WHERE action = 'lambda:DeleteFunction')"
        ).fetchone() == (shape == "broad_action",)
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
    if shape == "principals":
        from openhound_aws.lookup import AWSLookup

        lookup = AWSLookup(con)
        for account, expected in [("123456789012", size // 2), ("210987654321", size)]:
            # Exercise header changes through the real Python/Rust consumer.
            for batch in lookup.iter_native_conversion_batches_for_account(
                account, batch_size=17
            ):
                assert batch[2] is None or len(batch[2]) <= 64
                assert len(batch[5]) <= 17
            decisions = lookup.account_permission_rows(account).lambda_
            assert len(decisions) == expected
            assert all(not row[3].endswith(":blocked") for row in decisions)
        assert any(row[0].endswith(f"u{size - 1}") for row in decisions)
    if shape == "s3":
        assert con.execute(
            "SELECT count(*), sum(len(statements)) FROM aws.conversion_s3_principal_inputs"
        ).fetchone() == (size, size * 33)
        assert con.execute(
            "SELECT count(*) FROM aws.conversion_s3_partitions"
        ).fetchone() == (2,)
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
                "stages": stages,
                "spill_bytes": peak_spill,
                "database_bytes": (root / "lookup.duckdb").stat().st_size,
                **settings,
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
    assert results[1]["peak_kib"] < 1200 * 1024
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


@pytest.mark.parametrize("shape,size", [("resources", 1000), ("principals", 6000)])
def test_complex_programs_complete(tmp_path: Path, shape: str, size: int) -> None:
    run = subprocess.run(
        [sys.executable, __file__, str(tmp_path / shape), str(size), "256MB", shape],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print(shape, result)
    assert result["peak_kib"] < 1200 * 1024


@pytest.mark.parametrize("shape", ["not_action", "broad_action"])
def test_broad_action_programs_complete(tmp_path: Path, shape: str) -> None:
    run = subprocess.run(
        [sys.executable, __file__, str(tmp_path / shape), "1000", "512MB", shape],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print(shape, result)
    assert result["peak_kib"] < 1200 * 1024


@pytest.mark.parametrize("shape,size", [("selectors", 1000), ("s3", 2000)])
def test_populated_route_programs_complete(
    tmp_path: Path, shape: str, size: int
) -> None:
    run = subprocess.run(
        [sys.executable, __file__, str(tmp_path / shape), str(size), "512MB", shape],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print(shape, result)
    assert result["peak_kib"] < 1200 * 1024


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
        _run_child(
            Path(sys.argv[1]),
            int(sys.argv[2]),
            sys.argv[3],
            sys.argv[4] if len(sys.argv) > 4 else "balanced",
        )
    except Exception:
        print(
            json.dumps(
                {"failed_peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
            ),
            flush=True,
        )
        raise
