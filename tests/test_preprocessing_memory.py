"""Offline preprocessing pressure regression, with independent process RSS peaks."""

import gzip
import json
import os
import resource
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest


def _write_collection(root: Path, size: int, shape: str = "balanced") -> None:
    def write(name: str, rows: Iterable[dict[str, Any]]) -> None:
        folder = root / name
        folder.mkdir(parents=True, exist_ok=True)
        with gzip.open(folder / "synthetic.jsonl.gz", "wt") as stream:
            for row in rows:
                stream.write(json.dumps(row) + "\n")

    accounts = (
        [f"{i:012d}" for i in range(100)]
        if shape == "selector_catalog"
        else ["123456789012", "210987654321"]
    )
    write("accounts", ({"account_id": account} for account in accounts))
    write(
        "users",
        (
            {
                "arn": f"arn:aws:iam::{accounts[i % len(accounts)]}:user/u{i}",
                "account_id": accounts[i % len(accounts)],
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
                "entity_arn": f"arn:aws:iam::{accounts[i % len(accounts)]}:user/u{i}",
                "policy_name": "synthetic",
                "account_id": accounts[i % len(accounts)],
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
    if shape == "s3_requests":
        # One actual object action per principal, all same-account buckets.
        folder = root / "inline_policies"
        with gzip.open(folder / "synthetic.jsonl.gz", "rt") as stream:
            policies = [json.loads(line) for line in stream]
        for policy in policies:
            policy["policy_document"]["Statement"] = [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "lambda:InvokeFunction",
                    "Resource": "*:function:blocked",
                },
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            ]
        # Replace the generated file without accumulating the expanded request set.
        (folder / "synthetic.jsonl.gz").unlink()
        write("inline_policies", policies)

    write(
        "resources_with_identities",
        (
            {
                "arn": f"arn:aws:lambda:{['us-east-1', 'us-west-2'][i % 2]}:{accounts[i % len(accounts)]}:function:{'blocked' if i == 2 else f'f{i}'}",
                "owning_account_id": accounts[i % len(accounts)],
                "region": ["us-east-1", "us-west-2"][i % 2],
                "resource_type": "lambda:function",
                "service": "lambda",
                "properties": [],
            }
            for i in range(
                4
                if shape
                in {
                    "principals",
                    "not_action",
                    "broad_action",
                    "s3",
                    "s3_requests",
                    "s3_objects",
                    "selector_catalog",
                }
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
                    f"{accounts[i % len(accounts)]}:function:"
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
                if shape
                in {
                    "principals",
                    "not_action",
                    "broad_action",
                    "s3",
                    "s3_requests",
                    "s3_objects",
                    "selector_catalog",
                }
                else size * 2
            )
        ),
    )

    if shape in {"s3", "s3_requests", "s3_objects", "selector_catalog"}:
        write(
            "s3_buckets",
            (
                {
                    "arn": f"arn:aws:s3:::synthetic-{i}",
                    "account_id": accounts[i % len(accounts)],
                    "bucket": {"name": f"synthetic-{i}"},
                    "region": "us-east-1",
                    "tags_known": False,
                    "tags": [],
                }
                for i in range(5000 if shape == "s3_requests" else 2)
            ),
        )

    if shape in {"kms", "kms_payload", "kms_quota"}:
        key = "arn:aws:kms:us-east-1:123456789012:key/granted"
        keys = [key + str(i) for i in range(64)] if shape == "kms_payload" else [key]
        write(
            "kms_keys",
            [
                {
                    "arn": key,
                    "account_id": accounts[0],
                    "region": "us-east-1",
                    "key_metadata": {"Arn": key, "KeyManager": "CUSTOMER"},
                    "tags": [],
                    "aliases": [],
                    "grants": [
                        {
                            "GrantId": f"{i:064d}",
                            "GranteePrincipal": f"arn:aws:iam::{accounts[0]}:user/u0",
                            "Operations": ["Decrypt"]
                            if shape == "kms_payload"
                            else ["Decrypt", "Encrypt"],
                            "Constraints": {
                                "EncryptionContextEquals": {"tenant": str(i)}
                            },
                        }
                        for i in range(
                            1
                            if shape == "kms_payload"
                            else 50000
                            if shape == "kms_quota"
                            else 1500
                        )
                    ],
                }
                for key in keys
            ],
        )
        folder = root / "resources_with_identities"
        with gzip.open(folder / "synthetic.jsonl.gz", "at") as stream:
            for key in keys:
                stream.write(
                    json.dumps(
                        {
                            "arn": key,
                            "owning_account_id": accounts[0],
                            "region": "us-east-1",
                            "resource_type": "kms:key",
                            "service": "kms",
                            "properties": [],
                        }
                    )
                    + "\n"
                )

    if shape == "s3_objects":
        write(
            "s3_objects",
            (
                {
                    "bucket_arn": f"arn:aws:s3:::synthetic-{i % 2}",
                    "bucket_name": f"synthetic-{i % 2}",
                    "account_id": accounts[i % len(accounts)],
                    "object": {"Key": f"{i:08d}" + "x" * 400},
                }
                for i in range(1_000_000)
            ),
        )


def _run_child(root: Path, size: int, limit: str, shape: str = "balanced") -> None:
    import duckdb
    from openhound.core.progress import Progress

    from openhound_aws import preproc_compat, transforms
    from openhound_aws.main import app

    _write_collection(
        root / "input",
        4 if shape == "s3_consumer" else size,
        "s3" if shape == "s3_consumer" else shape,
    )
    os.environ["DLT_DATA_DIR"] = str(root / "dlt")
    connect = duckdb.connect

    def limited_connect(*args, **kwargs):
        kwargs["config"] = {
            "memory_limit": limit,
            "threads": "1" if shape.startswith("kms") else "2",
        }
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

    class CatalogComplete(Exception):
        pass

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
            result = execute(con, schema, filename, parameters)
            if (
                shape == "kms_payload"
                and filename == "56_native_independent_permission_requests.sql"
            ):
                # Isolate serialization from collected-array expansion: 64 keys,
                # 5,000 independent constrained grants each, already normalized.
                con.execute("""CREATE OR REPLACE TEMP TABLE native_independent_permission_requests AS
                    SELECT * REPLACE (
                        source_statement_id || j::VARCHAR AS source_statement_id,
                        json_object('EncryptionContextEquals', json_object('tenant', j::VARCHAR)) AS source_condition
                    ) FROM native_independent_permission_requests CROSS JOIN range(5000) t(j)
                    WHERE source_evaluation_type = 'kms_grant'""")
            if (
                shape == "selector_catalog"
                and filename == "60_identity_action_setup.sql"
            ):
                assert con.execute(
                    "SELECT count(*) FROM aws.identity_statement_selectors"
                ).fetchone() == (size * 32,)
                assert con.execute(
                    "SELECT count(*) FROM aws.identity_resource_selector_programs"
                ).fetchone() == (1,)
                raise CatalogComplete
            return result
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
    except CatalogComplete:
        print(
            json.dumps(
                {
                    "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "seconds": time.monotonic() - started,
                    "spill_bytes": peak_spill,
                    "stages": stages,
                    **settings,
                }
            ),
            flush=True,
        )
        return
    finally:
        stop.set()
        sampler.join()

    con = connect(
        str(root / "lookup.duckdb"),
        read_only=True,
        config={"memory_limit": limit, "threads": 1},
    )
    count = con.execute(
        "SELECT count(*) FROM aws.native_conversion_requests"
    ).fetchone()[0]
    assert count == (
        8
        if shape == "s3_consumer"
        else size * size
        + (
            320000
            if shape == "kms_payload"
            else 100000
            if shape == "kms_quota"
            else 3000
        )
        if shape in {"kms", "kms_payload", "kms_quota"}
        else size * (104 if shape == "not_action" else 106)
        if shape in {"not_action", "broad_action"}
        else size * 2
        if shape
        in {"principals", "s3", "s3_requests", "s3_objects", "selector_catalog"}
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
    if shape == "s3_requests":
        assert con.execute(
            "SELECT count(*) FROM aws.s3_object_permission_requests"
        ).fetchone() == (2_500_000,)
    if shape == "s3_objects":
        # Verify one payload at a time: a global list-column aggregate can
        # decode every long object key into nonspillable verification state.
        partitions = con.execute(
            "SELECT bucket_arn, partition_id FROM aws.conversion_s3_partitions "
            "WHERE partition_id > 0"
        ).fetchall()
        object_count = 0
        for bucket, partition_id in partitions:
            object_count += con.execute(
                "SELECT len(object_arns) FROM aws.conversion_s3_partitions "
                "WHERE bucket_arn = ? AND partition_id = ?",
                [bucket, partition_id],
            ).fetchone()[0]
        assert object_count == 1_000_000
    if shape in {"kms", "kms_payload", "kms_quota"}:
        from openhound_aws.lookup import AWSLookup

        seen = 0
        for batch in AWSLookup(con).iter_native_conversion_batches_for_account(
            "123456789012"
        ):
            payloads = [json.loads(program) for program in batch[4]]
            assert sum(len(p["authorization_sources"]) for p in payloads) <= 1024
            for request in batch[5]:
                source_id = request["authorization_source_id"]
                if source_id == NO_PROGRAM:
                    continue
                source = payloads[request["resource_id"]]["authorization_sources"][
                    source_id
                ]
                assert source["evaluation_type"] == "kms_grant"
                assert (
                    source["evaluation_scope"]
                    == payloads[request["resource_id"]]["arn"]
                )
                assert source["statement"]["Condition"]["EncryptionContextEquals"][
                    "tenant"
                ].isdigit()
                seen += 1
        assert seen == (
            320000
            if shape == "kms_payload"
            else 100000
            if shape == "kms_quota"
            else 3000
        )

    if shape == "s3_consumer":
        from openhound_aws.lookup import AWSLookup
        from openhound_aws.permissions.dispatcher import (
            AccountProjectionContext,
            account_s3_permission_edges,
        )

        con.close()
        con = connect(
            str(root / "lookup.duckdb"), config={"memory_limit": limit, "threads": 1}
        )
        con.execute(
            """INSERT INTO aws.s3_permission_candidates
            (principal_arn, principal_account_id, action, resource_arn, resource_account_id,
             resource_type, authorization_source, boundary_mode, evaluation_arn,
             policy_resource_arn, resource_has_policy, evaluation_complete,
             contains_policy_variables, requires_resource_context, requires_condition_evaluation)
            SELECT 'arn:aws:iam::123456789012:user/p' || lpad(i::VARCHAR, 8, '0'), '123456789012',
                   's3:GetObject', 'arn:aws:s3:::synthetic-0', '123456789012',
                   's3:bucket', 's3_acl', 'deny_only', 'arn:aws:s3:::synthetic-0',
                   'arn:aws:s3:::synthetic-0', false, true, false, false, false
            FROM range(?) t(i)""",
            [size],
        )
        lookup = AWSLookup(con)
        consumed = 0
        candidates = lookup._iter_s3_candidates

        def measured_candidates(bucket):
            nonlocal consumed
            for candidate in candidates(bucket):
                consumed += 1
                yield candidate

        lookup._iter_s3_candidates = measured_candidates
        from openhound_aws.permissions import dispatcher

        evaluators = []
        permissions_class = dispatcher.S3Permissions

        def capture_evaluator(*args, **kwargs):
            evaluator = permissions_class(*args, **kwargs)
            if evaluator.resource_arn == "arn:aws:s3:::synthetic-0":
                evaluators.append(evaluator)
            return evaluator

        dispatcher.S3Permissions = capture_evaluator
        edges = account_s3_permission_edges(
            AccountProjectionContext("123456789012", lookup), ()
        )
        first = next(edges)
        assert first is not None
        # Assert backpressure through the real consumer, including projection.
        assert consumed <= 128, consumed
        assert 1 + sum(1 for _ in edges) == size
        assert consumed == size
        # Reuse the actual evaluator constructed by the dispatcher. Streaming
        # must remain replayable rather than turning the cursor into one-shot input.
        assert sum(1 for _ in evaluators[0].permission_candidates) == size
        assert consumed == size * 2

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


def _run_s3_direct_child(
    root: Path, size: int, limit: str, objects: int = 1, statements: int = 800
) -> None:
    # Reuse the populated SQL fixture, then scale normalized inputs to isolate
    # conversion from preprocessing. Twenty shared policies, forty statements
    # each, fit the IAM managed-policy attachment and document-size quotas.
    from test_policy_eval_transforms import (
        ACCOUNT_ID,
        BUCKET_ARN,
        OBJECT_ARN,
        _insert_s3_bucket,
        _setup_connection,
    )

    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.dispatcher import (
        AccountProjectionContext,
        account_s3_permission_edges,
    )
    from openhound_aws.transforms import transforms

    root.mkdir(parents=True)
    con = _setup_connection(str(root / "lookup.duckdb"))
    con.execute("SET memory_limit = '" + limit + "'")
    con.execute("SET threads = 1")
    _insert_s3_bucket(con, acl={})
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": OBJECT_ARN + ("*" if objects > 1 else ""),
        }
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', ?::JSON)",
        [BUCKET_ARN, json.dumps(policy)],
    )
    transforms(con)
    con.execute(
        """CREATE OR REPLACE TABLE aws.principal_condition_context AS
        SELECT * REPLACE (
            'arn:aws:iam::123456789012:user/p' || lpad(i::VARCHAR, 8, '0') AS principal_arn,
            'p' || i::VARCHAR AS username, 'AIDA' || i::VARCHAR AS userid
        ) FROM aws.principal_condition_context CROSS JOIN range(?) t(i)
        WHERE principal_type = 'IAMUser'""",
        [size],
    )
    con.execute(
        """CREATE OR REPLACE TABLE aws.principal_constraint_inputs AS
        SELECT c.principal_arn, true AS has_context, c.account_id,
               c.principal_type, c.username, c.userid, c.tags::VARCHAR AS tags,
               c.principal_tags_known, c.org_id, c.org_path, false AS has_boundary,
               'policy-' || (j // 40)::VARCHAR || '-' || (j % 40)::VARCHAR AS statement_id,
               'identity' AS policy_eval_type,
               'policy-' || (j // 40)::VARCHAR AS evaluation_scope,
               'policy-' || (j // 40)::VARCHAR AS policy_identifier,
               json_object('Sid', 'S' || (j % 40)::VARCHAR, 'Effect', 'Allow',
                   'Action', 's3:GetObject', 'Resource',
                   'arn:aws:s3:::other-bucket/object-' || (j % 40)::VARCHAR)::VARCHAR AS statement_json,
               NULL::VARCHAR AS condition, '2012-10-17' AS policy_version
        FROM aws.principal_condition_context c CROSS JOIN range(?) t(j)""",
        [statements],
    )
    if objects > 1:
        con.execute(
            """UPDATE aws.conversion_s3_partitions SET object_arns =
            (SELECT list(? || '-' || i::VARCHAR ORDER BY i) FROM range(?) t(i))
            WHERE partition_id > 0""",
            [OBJECT_ARN, objects],
        )
    con.execute("CHECKPOINT")
    print(
        json.dumps(
            {
                "phase": "inputs",
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        ),
        flush=True,
    )
    lookup = AWSLookup(con)
    started = time.monotonic()
    seen = bytearray((size * objects + 7) // 8)
    count = 0
    for edge in account_s3_permission_edges(
        AccountProjectionContext(ACCOUNT_ID, lookup), ()
    ):
        if objects == 1:
            assert edge.end.value == OBJECT_ARN
            target = 0
        else:
            assert edge.end.value.startswith(OBJECT_ARN + "-")
            target = int(edge.end.value.rsplit("-", 1)[1])
        principal = int(edge.start.value.rsplit("/p", 1)[1])
        assert 0 <= principal < size and 0 <= target < objects
        byte, bit = divmod(principal * objects + target, 8)
        assert not seen[byte] & (1 << bit)
        seen[byte] |= 1 << bit
        count += 1
    assert count == size * objects
    print(
        json.dumps(
            {
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "seconds": time.monotonic() - started,
                "edges": count,
            }
        ),
        flush=True,
    )
    con.close()


@pytest.mark.memory_pressure
def test_s3_direct_object_dispatch_is_bounded(tmp_path: Path) -> None:
    peaks = []
    for size, limit in ((1000, "2GB"), (5000, "2GB"), (5000, "512MB")):
        run = subprocess.run(
            [
                sys.executable,
                __file__,
                str(tmp_path / (str(size) + limit)),
                str(size),
                limit,
                "s3_direct",
            ],
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        result = json.loads(run.stdout.splitlines()[-1])
        print("s3_direct", size, limit, result)
        assert result["peak_kib"] < 1000 * 1024
        peaks.append(result["peak_kib"])
    assert peaks[1] < peaks[0] * 1.8


@pytest.mark.memory_pressure
def test_kms_grant_array_completes_offline(tmp_path: Path) -> None:
    run = subprocess.run(
        [sys.executable, __file__, str(tmp_path / "kms"), "4", "512MB", "kms"],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print("kms", result)
    assert result["peak_kib"] < 1200 * 1024


@pytest.mark.memory_pressure
def test_kms_source_payload_completes(tmp_path: Path) -> None:
    run = subprocess.run(
        [
            sys.executable,
            __file__,
            str(tmp_path / "kms_payload"),
            "4",
            "512MB",
            "kms_payload",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print("kms_payload", result)
    assert result["peak_kib"] < 1400 * 1024


@pytest.mark.memory_pressure
def test_s3_dispatcher_streams_candidate_projection(tmp_path: Path) -> None:
    peaks = []
    for size in (100000, 500000):
        run = subprocess.run(
            [
                sys.executable,
                __file__,
                str(tmp_path / str(size)),
                str(size),
                "512MB",
                "s3_consumer",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        result = json.loads(run.stdout.splitlines()[-1])
        print("s3_consumer", size, result)
        peaks.append(result["peak_kib"])
    # DuckDB may fill more of the fixed budget for the larger scalar sort.
    assert peaks[1] < peaks[0] * 1.8
    assert peaks[1] < 900 * 1024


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
@pytest.mark.memory_pressure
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
@pytest.mark.memory_pressure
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
@pytest.mark.memory_pressure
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


@pytest.mark.parametrize("shape,size", [("s3_requests", 1000), ("s3_objects", 4)])
@pytest.mark.memory_pressure
def test_s3_packaging_completes(tmp_path: Path, shape: str, size: int) -> None:
    run = subprocess.run(
        [sys.executable, __file__, str(tmp_path / shape), str(size), "512MB", shape],
        check=False,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print(shape, result)
    assert result["peak_kib"] < 2000 * 1024


@pytest.mark.memory_pressure
def test_selector_catalog_completes_before_action_batching(tmp_path: Path) -> None:
    run = subprocess.run(
        [
            sys.executable,
            __file__,
            str(tmp_path / "catalog"),
            "50000",
            "512MB",
            "selector_catalog",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print("selector_catalog", result)
    assert result["peak_kib"] < 2000 * 1024


@pytest.mark.memory_pressure
def test_organization_lists_are_batched_across_accounts(tmp_path: Path) -> None:
    import duckdb

    from openhound_aws import transforms

    with duckdb.connect(
        str(tmp_path / "organizations.db"),
        config={"memory_limit": "128MB", "threads": 1},
    ) as con:
        con.execute("CREATE SCHEMA aws")
        con.execute("""CREATE TABLE aws.organization_entity_accounts AS
            SELECT 'a' || i::VARCHAR AS target_account_id, 'o' AS organization_id,
                   'ou' || j::VARCHAR AS entity_id, 'ORGANIZATIONAL_UNIT' AS entity_type,
                   j AS distance_to_account
            FROM range(10000) accounts(i) CROSS JOIN range(6) levels(j)""")
        con.execute(
            """CREATE TABLE aws.organizations AS SELECT '{"ManagementAccountId":"owner"}'::JSON AS organization"""
        )
        transforms.materialize_account_organization_context(con, "aws")
        assert con.execute(
            "SELECT count(*) FROM aws.account_organization_context"
        ).fetchone() == (10000,)
        assert con.execute(
            "SELECT org_path FROM aws.account_organization_context WHERE account_id = 'a9999'"
        ).fetchone() == ("o/ou5/ou4/ou3/ou2/ou1/ou0/",)
        con.execute("""CREATE TABLE aws.effective_organization_policy_accounts AS
            SELECT target_account_id, entity_id AS attachment_target_id,
                   'scp' AS policy_eval_type, '{}'::JSON AS policy_document
            FROM aws.organization_entity_accounts""")
        con.execute("""CREATE TABLE aws.organization_policy_statements AS
            SELECT target_account_id, attachment_target_id, policy_eval_type,
                   attachment_target_id AS statement_id, 'p' AS policy_id,
                   '2012-10-17' AS policy_version,
                   '{"Effect":"Allow","Action":"*","Resource":"*"}'::JSON AS statement_json
            FROM aws.effective_organization_policy_accounts""")
        # The program setup's other input is empty for this organization-only probe.
        con.execute("""CREATE TEMP TABLE native_independent_permission_requests (
            evaluation_arn VARCHAR, resource_type VARCHAR, source_evaluation_type VARCHAR,
            policy_resource_arn VARCHAR, source_statement_id VARCHAR, source_condition VARCHAR);
            CREATE TEMP TABLE permission_target_dimensions (target_id UINTEGER, arn VARCHAR, resource_type VARCHAR)""")
        transforms._execute_sql(con, "aws", "61_native_program_setup.sql")
        for start in range(0, 10000, 64):
            transforms._execute_sql(
                con,
                "aws",
                "61_native_organization_program_batch.sql",
                [start, start + 64],
            )
        assert (
            con.execute("""SELECT count(*), min(json_array_length(program, '$.scopes')),
            max(json_array_length(program, '$.statements')) FROM aws.native_organization_programs""").fetchone()
            == (10000, 6, 6)
        )


@pytest.mark.memory_pressure
def test_s3_scalar_handoff_replays_large_bucket_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import duckdb
    from openhound.core.progress import Progress

    from openhound_aws import transforms
    from openhound_aws.lookup import AWSLookup
    from openhound_aws.main import app

    _write_collection(tmp_path / "input", 4, "s3")
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    app.preprocessor(
        input_path=tmp_path / "input",
        output_file=tmp_path / "lookup.duckdb",
        progress=Progress.log,
    )
    with duckdb.connect(
        str(tmp_path / "lookup.duckdb"), config={"memory_limit": "512MB", "threads": 1}
    ) as con:
        con.execute("""INSERT INTO aws.s3_object_permission_requests
            SELECT 'arn:aws:s3:::synthetic-0', 'arn:aws:iam::123456789012:user/p' || i::VARCHAR,
                   '123456789012', 's3:GetObject' FROM range(500000) t(i)""")
        con.execute("""INSERT INTO aws.s3_permission_candidates
            (principal_arn, principal_account_id, action, resource_arn, resource_account_id,
             resource_type, authorization_source, boundary_mode, evaluation_arn,
             policy_resource_arn, resource_has_policy, evaluation_complete,
             contains_policy_variables, requires_resource_context, requires_condition_evaluation)
            SELECT 'arn:aws:iam::123456789012:user/p' || i::VARCHAR, '123456789012',
                   's3:GetObject', 'arn:aws:s3:::synthetic-0', '123456789012',
                   's3:bucket', 'acl', 'deny_only', 'arn:aws:s3:::synthetic-0',
                   'arn:aws:s3:::synthetic-0', false, true, false, false, false
            FROM range(500000) t(i)""")
        # Populated policies across many buckets exercise the sibling statement
        # aggregate as well as the two scalar handoffs. No principal product needed.
        con.execute("""CREATE OR REPLACE TABLE aws.s3_bucket_authorization_context AS
            SELECT '123456789012' AS account_id, 'arn:aws:s3:::b' || i::VARCHAR AS bucket_arn,
                   NULL::VARCHAR AS object_ownership, false AS ignore_public_acls,
                   false AS restrict_public_buckets, '[]'::JSON AS resource_tags,
                   false AS resource_tags_known FROM range(2000) t(i)
            UNION ALL SELECT '123456789012', 'arn:aws:s3:::synthetic-0', NULL, false, false, '[]'::JSON, false""")
        con.execute("""INSERT INTO aws.resource_policy_statements
            (policy_resource_arn, resource_type, resource_account_id, statement_id,
             policy_eval_type, statement_json, effect, has_action, has_not_action,
             has_resource, has_not_resource, policy_version)
            SELECT bucket_arn, 's3:bucket', account_id, bucket_arn || ':' || j::VARCHAR,
                   'resource', '{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}'::JSON,
                   'Deny', true, false, true, false, '2012-10-17'
            FROM aws.s3_bucket_authorization_context CROSS JOIN range(32) t(j)""")
        transforms.materialize_s3_partitions(con, "aws")
        assert con.execute(
            "SELECT sum(len(statements)) FROM aws.conversion_s3_partitions"
        ).fetchone() == (2001 * 32,)
        lookup = AWSLookup(con)
        partition = next(
            p
            for p in lookup.iter_s3_conversion_partitions_for_account("123456789012")
            if p.bucket_arn == "arn:aws:s3:::synthetic-0"
        )
        for _ in range(2):
            assert sum(1 for _ in partition.object_requests) == 500000
            assert sum(1 for _ in partition.candidates) == 500000


@pytest.mark.memory_pressure
def test_s3_not_action_expansion_is_bounded(tmp_path: Path) -> None:
    import duckdb

    from openhound_aws import transforms

    with duckdb.connect(
        str(tmp_path / "actions.db"), config={"memory_limit": "128MB", "threads": 1}
    ) as con:
        con.execute("CREATE SCHEMA aws")
        transforms.create_permission_catalogs(con, "aws")
        transforms._execute_sql(con, "aws", "10_policy_macros.sql")
        con.execute("""CREATE TABLE aws.policy_statements AS
            SELECT 's' || i::VARCHAR AS statement_id, 'p' || (i // 32)::VARCHAR AS principal_arn,
                   false AS has_not_resource, true AS has_resource, false AS has_action,
                   true AS has_not_action, 'Allow' AS effect, 'identity' AS policy_eval_type
            FROM range(64000) t(i)""")
        con.execute("""CREATE TEMP TABLE resource_patterns AS
            SELECT statement_id, policy_eval_type, effect, '*' AS resource_pattern
            FROM aws.policy_statements;
            CREATE TEMP TABLE action_patterns (statement_id VARCHAR, action_pattern VARCHAR);
            CREATE TEMP TABLE not_action_patterns AS
            SELECT statement_id, 's3:DeleteObject' AS not_action_pattern FROM aws.policy_statements""")
        transforms.materialize_s3_identity_actions(con, "aws")
        assert con.execute(
            "SELECT count(DISTINCT principal_arn) FROM s3_object_identity_actions WHERE action = 's3:GetObject'"
        ).fetchone() == (2000,)
        assert con.execute(
            "SELECT count(*) FROM s3_object_identity_actions WHERE action = 's3:DeleteObject'"
        ).fetchone() == (0,)


def test_native_handoff_loads_only_referenced_organization_programs(
    tmp_path: Path,
) -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect(
        str(tmp_path / "handoff.db"), config={"memory_limit": "128MB", "threads": 1}
    ) as con:
        con.execute("""CREATE SCHEMA aws;
            CREATE TABLE aws.native_conversion_account_headers AS
            SELECT 'a' AS account_id, 0 AS principal_partition_id,
                   ['principal'] AS principal_programs, []::VARCHAR[] AS organization_programs;
            CREATE TABLE aws.native_conversion_resource_batches AS
            SELECT 0 AS partition_id, ['resource'] AS resource_programs;
            CREATE TABLE aws.native_conversion_organization_programs AS
            SELECT 'a' AS account_id, i::UINTEGER AS program_id, 'program' || i::VARCHAR AS program
            FROM range(10000) t(i);
            CREATE TABLE aws.native_conversion_requests AS
            SELECT 'a' AS account_id, 0 AS principal_partition_id, 0 AS partition_id,
                   0::UINTEGER AS principal_id, 'lambda:InvokeFunction' AS action,
                   0 AS resource_id, 9999::UINTEGER AS scp_program_id,
                   4999::UINTEGER AS rcp_program_id, 4294967295::UINTEGER AS authorization_source_id,
                   'arn' AS output_arn, 'a' AS output_account_id, 'lambda:function' AS output_resource_type,
                   false AS resource_has_policy, true AS same_account, 'lambda' AS consumer,
                   true AS require_identity_allow, false AS evaluate_resource_policy,
                   false AS require_resource_policy_allow, false AS require_boundary_allow
            FROM range(2)""")
        batches = list(
            AWSLookup(con).iter_native_conversion_batches_for_account("a", batch_size=1)
        )
        assert len(batches) == 2
        for batch in batches:
            assert batch[3] == ["program4999", "program9999"]
            assert batch[5][0]["scp_program_id"] == 1
            assert batch[5][0]["rcp_program_id"] == 0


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


def test_lambda_projection_streams_resource_groups() -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.dispatcher import (
        AccountProjectionContext,
        account_lambda_permission_edges,
    )

    consumed = 0

    def rows() -> Iterator[tuple]:
        nonlocal consumed
        for function in range(10):
            for user in range(100):
                consumed += 1
                yield (
                    f"arn:aws:iam::123456789012:user/u{user:05d}",
                    "123456789012",
                    "lambda:InvokeFunction",
                    f"arn:aws:lambda:us-east-1:123456789012:function:f{function:05d}",
                    "123456789012",
                    "lambda:function",
                    False,
                    "[]",
                )

    with duckdb.connect() as con:
        edges = account_lambda_permission_edges(
            AccountProjectionContext("123456789012", AWSLookup(con)), rows()
        )
        assert next(edges).kind == "AWS_CanInvokeLambdaFunction"
        assert consumed <= 101
        assert 1 + sum(1 for _ in edges) == 1000


@pytest.mark.memory_pressure
def test_kms_context_keeps_permissions_on_disk(tmp_path: Path) -> None:
    run = subprocess.run(
        [
            sys.executable,
            __file__,
            str(tmp_path / "kms-context"),
            "1000",
            "512MB",
            "native_kms",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print("native_kms", result, flush=True)
    assert result["peak_kib"] < 600 * 1024


@pytest.mark.memory_pressure
def test_s3_identity_results_stay_on_disk(tmp_path: Path) -> None:
    run = subprocess.run(
        [
            sys.executable,
            __file__,
            str(tmp_path / "s3-identity"),
            "1000",
            "512MB",
            "native_s3",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    result = json.loads(run.stdout.splitlines()[-1])
    print("native_s3", result, flush=True)
    assert result["peak_kib"] < 600 * 1024


def _run_native_account_child(
    root: Path,
    users: int,
    limit: str,
    *,
    kms: bool = False,
    s3: bool = False,
) -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.native_evaluation import (
        evaluate_native_account_batches,
    )

    # Retain collected-file preprocessing as the source of the native contract.
    _run_child(root, 4, limit)
    con = duckdb.connect(str(root / "lookup.duckdb"), read_only=not s3)
    seed = next(
        AWSLookup(con).iter_native_conversion_batches_for_account("123456789012")
    )
    principal = json.loads(seed[2][0])
    principal["identity"] = principal["identity"][:1]
    if kms:
        principal["identity"][0]["statement"]["Action"] = "kms:Decrypt"
    resource_program = json.loads(seed[4][0])
    request = next(r for r in seed[5] if r["consumer"] == "primary")
    if kms:
        resource_program["resource_type"] = "kms:key"
        request = dict(request, action="kms:Decrypt", output_resource_type="kms:key")
    if s3:
        principal["identity"][0]["statement"]["Action"] = "s3:ListBucket"
        resource_program["resource_type"] = "s3:bucket"
        request = dict(
            request, action="s3:ListBucket", output_resource_type="s3:bucket"
        )
    functions = 1000 if users == 1000 else 2000

    def batches() -> Iterator[tuple[Any, ...]]:
        for start in range(0, users, 64):
            principals = []
            for index in range(start, min(users, start + 64)):
                payload = json.loads(json.dumps(principal))
                payload["principal_arn"] = (
                    f"arn:aws:iam::123456789012:user/u{index:05d}"
                )
                principals.append(json.dumps(payload))
            for offset in range(0, functions, 512):
                resources = []
                resource_arns = []
                for index in range(offset, min(functions, offset + 512)):
                    payload = json.loads(json.dumps(resource_program))
                    payload["arn"] = (
                        f"arn:aws:lambda:us-east-1:123456789012:function:f{index:05d}"
                    )
                    if kms:
                        payload["arn"] = (
                            f"arn:aws:kms:us-east-1:123456789012:key/k{index:05d}"
                        )
                    if s3:
                        payload["arn"] = f"arn:aws:s3:::b{index:05d}"
                    resources.append(json.dumps(payload))
                    resource_arns.append(payload["arn"])
                requests = []
                for principal_id in range(len(principals)):
                    for resource_id in range(len(resources)):
                        requests.append(
                            dict(
                                request,
                                principal_id=principal_id,
                                resource_id=resource_id,
                                output_arn=resource_arns[resource_id],
                                output_account_id="123456789012",
                            )
                        )
                        if len(requests) == 1024:
                            yield (
                                "123456789012",
                                0,
                                principals,
                                [],
                                resources,
                                requests,
                            )
                            requests = []
                if requests:
                    yield ("123456789012", 0, principals, [], resources, requests)

    started = time.monotonic()
    rows = evaluate_native_account_batches("123456789012", batches(), connection=con)
    expected = users * functions
    if s3:
        from openhound_aws.permissions.dispatcher import (
            AccountProjectionContext,
            account_s3_permission_edges,
        )

        con.execute(
            """INSERT INTO aws.conversion_s3_partitions
            (account_id, bucket_arn, partition_id, object_ownership, ignore_public_acls,
             restrict_public_buckets, resource_tags, resource_tags_known, policy_is_public,
             statements, object_arns)
            SELECT '123456789012', 'arn:aws:s3:::b' || lpad(i::VARCHAR, 5, '0'), 0,
                   'BucketOwnerEnforced', false, false, '{}', true, false, NULL, []
            FROM range(?) t(i)""",
            [functions],
        )
        edges = account_s3_permission_edges(
            AccountProjectionContext("123456789012", AWSLookup(con)), rows.s3
        )
        assert next(edges).kind == "AWS_CanListBucket"
        edges.close()
        print(
            json.dumps(
                {
                    "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "seconds": time.monotonic() - started,
                    "routes": expected,
                }
            ),
            flush=True,
        )
        return
    if kms:
        from openhound_aws.permissions.dispatcher import build_account_kms_context

        context = build_account_kms_context("123456789012", AWSLookup(con), rows.kms)
        assert len(context.evaluators_by_arn) == functions
        for key in list(context.evaluators_by_arn)[::100]:
            projector = context.evaluators_by_arn[key]
            assert len(projector.permissions) == users
            assert (
                projector.effective_permission(
                    "arn:aws:iam::123456789012:user/u00000", "kms:Decrypt"
                )
                is not None
            )
        print(
            json.dumps(
                {
                    "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "seconds": time.monotonic() - started,
                    "routes": expected,
                }
            ),
            flush=True,
        )
        return
    # Replay both projection and full stream, checking uniqueness and stable order
    # without materializing the outputs in the measuring process.
    for selected, key in [
        (rows.all, lambda r: (r[0], r[5], r[3], r[2])),
        (rows.lambda_, lambda r: (r[3], r[2], r[0])),
    ]:
        count = 0
        previous = None
        for row in selected:
            current = key(row)
            assert previous is None or previous < current
            assert row[2] == "lambda:InvokeFunction"
            previous = current
            count += 1
        assert count == expected, (count, expected)
    print(
        json.dumps(
            {
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "seconds": time.monotonic() - started,
                "routes": expected,
            }
        ),
        flush=True,
    )


@pytest.mark.memory_pressure
def test_native_account_results_are_bounded(tmp_path: Path) -> None:
    peaks = []
    for users, limit in [(1000, "2GB"), (5000, "2GB"), (5000, "512MB")]:
        run = subprocess.run(
            [
                sys.executable,
                __file__,
                str(tmp_path / f"{users}-{limit}"),
                str(users),
                limit,
                "native_account",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        result = json.loads(run.stdout.splitlines()[-1])
        print("native_account", users, limit, result, flush=True)
        assert result["peak_kib"] < 600 * 1024
        peaks.append(result["peak_kib"])
    assert peaks[1] < peaks[0] * 1.6


if __name__ == "__main__":
    try:
        if len(sys.argv) > 4 and sys.argv[4] == "native_s3":
            _run_native_account_child(
                Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], s3=True
            )
        elif len(sys.argv) > 4 and sys.argv[4] == "native_kms":
            _run_native_account_child(
                Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], kms=True
            )
        elif len(sys.argv) > 4 and sys.argv[4] == "native_account":
            _run_native_account_child(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
        elif len(sys.argv) > 4 and sys.argv[4] == "s3_direct":
            _run_s3_direct_child(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
        else:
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
