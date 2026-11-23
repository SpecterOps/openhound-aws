"""Offline preprocessing handoff, failure and streaming behaviour."""

import gzip
import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest


def _write_collection(
    root: Path, size: int, shape: str = "balanced", scale: float = 1.0
) -> None:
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
                for i in range(
                    max(2, int(5000 * scale)) if shape == "s3_requests" else 2
                )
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
                            else max(1, int(50000 * scale))
                            if shape == "kms_quota"
                            else max(1, int(1500 * scale))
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
                for i in range(max(1, int(1_000_000 * scale)))
            ),
        )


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


@pytest.mark.parametrize("after_conversion", [False, True])
@pytest.mark.parametrize("rerun", [False, True])
def test_transformer_error_fails_preprocessing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rerun: bool,
    after_conversion: bool,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import logging

    import click
    import duckdb
    import openhound.core.preproc as core_preproc
    from openhound.core.progress import Progress

    from openhound_aws import transforms
    from openhound_aws.main import app

    reader_before = core_preproc.resource_files
    if after_conversion:
        from openhound.core.convert import Converter

        previous = Converter(
            "previous_graph", tmp_path / "input", None, tmp_path / "graph"
        ).pipeline
        assert previous.is_active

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
    failure = duckdb.OutOfMemoryException("forced transformer failure")
    injected = []

    def fail(con, schema, filename, parameters=None):
        if filename == "110_lookup_indexes.sql":
            injected.append(filename)
            raise failure
        return execute(con, schema, filename, parameters)

    monkeypatch.setattr(transforms, "_execute_sql", fail)
    # A standalone run imports OpenHound above, whose logging setup replaces
    # pytest's root capture handler. Capture this command logger explicitly.
    logger = logging.getLogger("openhound_aws.errors")
    monkeypatch.setattr(logger, "handlers", [caplog.handler])
    monkeypatch.setattr(logger, "propagate", False)
    with (
        caplog.at_level(logging.DEBUG, logger="openhound_aws.errors"),
        pytest.raises(click.exceptions.Exit) as caught,
    ):
        app.preprocessor(**kwargs)

    assert injected == ["110_lookup_indexes.sql"]
    assert caught.value.exit_code == 1
    assert core_preproc.resource_files is reader_before
    with duckdb.connect(str(kwargs["output_file"]), read_only=True) as con:
        assert con.execute("SELECT count(*) FROM aws.accounts").fetchone() == (2,)
    assert isinstance(caught.value.__context__, RuntimeError)
    assert caught.value.__context__.__cause__ is failure
    assert "forced transformer failure" not in caplog.text
    assert "forced transformer failure" not in str(caught.value.__context__)
    reports = [r for r in caplog.records if "AWS preprocess failed" in r.message]
    assert len(reports) == 1
    assert "OutOfMemoryException" in reports[0].message
    assert "AWS preprocess diagnostic" in caplog.text
    output = capsys.readouterr()
    assert "forced transformer failure" not in output.out + output.err
    assert "Traceback" not in output.out + output.err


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
