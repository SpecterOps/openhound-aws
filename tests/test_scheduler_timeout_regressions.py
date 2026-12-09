"""Desired scheduler behavior for the OHAWS-73 synthetic timeout scenarios."""

import pytest
from scheduler_timeout_helpers import run_scheduler_case

ACCOUNT = "111111111111"
OTHER_ACCOUNT = "222222222222"
REGION = "me-south-1"
FIRST_JOB = 73001
RECOVERY_JOB = 73002


@pytest.mark.parametrize(
    ("case", "operation", "code", "retained_node", "independent_node"),
    [
        (
            "cloudformation",
            "ListStackSets",
            "ReadTimeoutError",
            f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stackset/fixture-id",
            f"arn:aws:ec2:{REGION}:{OTHER_ACCOUNT}:instance/i-22222222",
        ),
        (
            "ec2",
            "DescribeInstances",
            "ConnectTimeoutError",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-11111111",
            f"arn:aws:cloudformation:{REGION}:{OTHER_ACCOUNT}:stackset/fixture-id",
        ),
    ],
)
def test_scheduled_timeout_preserves_partial_output_without_traceback(
    case,
    operation,
    code,
    retained_node,
    independent_node,
    tmp_path,
):
    root, outcomes, events, records = run_scheduler_case(
        case,
        tmp_path,
        run_name=f"regression-{case}",
    )
    assert not [
        e for e in events if e["kind"] in ("network_rejected", "unexpected_bhe_path")
    ]
    assert [job["job_id"] for job in outcomes] == [FIRST_JOB, RECOVERY_JOB]
    assert outcomes[1]["status"] == "complete", "The healthy follow-up must complete"

    faults = [e for e in events if e["kind"] == "fault"]
    assert faults, f"The fixture must actually inject {operation} {code}"
    assert all(
        (e["operation"], e["error"], e["account"], e["region"], e["page"])
        == (operation, code, ACCOUNT, REGION, "page-2")
        for e in faults
    )
    attempts = {}
    for fault in faults:
        attempts.setdefault(fault["invocation"], set()).add(fault["attempt"])
    assert {1, 2} in attempts.values(), (
        "The fault must exhaust the configured SDK retries"
    )
    assert any(
        e["kind"] == "yield"
        and e["arn"] == retained_node
        and e["time_ns"] < min(fault["time_ns"] for fault in faults)
        for e in events
    ), f"The fixture must yield {retained_node} before the timeout"

    uploads = {
        node
        for e in events
        if e["kind"] == "upload_accepted" and e["job_id"] == FIRST_JOB
        for node in e["node_ids"]
    }
    violations = []
    if missing := {retained_node, independent_node} - uploads:
        violations.append(
            f"job {FIRST_JOB} ({outcomes[0]['status']}) did not upload {sorted(missing)}"
        )
    if any(
        "Traceback (most recent call last)" in p.read_text()
        for p in root.glob("process-*.log")
    ):
        violations.append("consumer text log contains a Python traceback")
    if any(
        "Traceback (most recent call last)" in (r.get("exception") or "")
        for r in records
    ):
        violations.append("consumer JSON log contains a serialized Python traceback")
    if not any(
        all(
            part in r["message"]
            for part in (
                f"operation={case}:{operation}",
                f"error_code={code}",
                f"account={ACCOUNT}",
                f"region={REGION}",
                "count=1",
            )
        )
        for r in records
    ):
        violations.append(
            f"the final failed-call summary omits the scoped {case}:{operation} {code}"
        )
    if any(
        '"collected": []' in r["message"] and "collection interrupted" in r["message"]
        for r in records
        if r["message"].startswith("AWS collection summary:")
    ):
        violations.append(
            "the account summary reports zero collected and globally interrupted inventory"
        )
    assert not violations, "\n".join(violations)


def test_all_enabled_regions_are_collected(tmp_path):
    expected = {
        (ACCOUNT, REGION),
        (ACCOUNT, "us-east-1"),
        (OTHER_ACCOUNT, "us-east-1"),
        (OTHER_ACCOUNT, "eu-west-1"),
    }
    _, outcomes, events, _ = run_scheduler_case(
        "healthy",
        tmp_path,
        run_name="regions-default",
        settings={"OHAWS_REPRO_MULTI_REGION": "1"},
    )
    assert [e["status"] for e in outcomes] == ["complete"]
    assert not [
        e for e in events if e["kind"] in ("network_rejected", "unexpected_bhe_path")
    ]
    unexpected = []
    for operation in ("DescribeInstances", "ListStackSets"):
        scopes = {
            (e["account"], e["region"])
            for e in events
            if e["kind"] == "request" and e["operation"] == operation
        }
        if scopes != expected:
            unexpected.append(
                f"{operation} called {sorted(scopes)}; expected {sorted(expected)}"
            )
    assert not unexpected, "\n".join(unexpected)


def test_regional_inventory_waits_for_current_account_region(tmp_path):
    _, outcomes, events, _ = run_scheduler_case(
        "healthy",
        tmp_path,
        run_name="regions-serialized",
        settings={"OHAWS_REPRO_MULTI_REGION": "1", "OHAWS_REPRO_SERIAL_PROBE": "1"},
    )
    assert [job["status"] for job in outcomes] == ["complete"]
    assert any(e["kind"] == "regional_probe_finished" for e in events)
    inventory_scopes = {
        (e["account"], e["region"])
        for e in events
        if e["kind"] == "request" and e["operation"] == "DescribeInstances"
    }
    assert len(inventory_scopes) >= 2, (
        "The fixture must exercise multiple account-regions"
    )
    overlap = [
        f"{e['operation']} started in {e['concurrent']} while {e['blocked']} was still in flight"
        for e in events
        if e["kind"] == "regional_overlap"
    ]
    assert not overlap, "\n".join(overlap)


def test_no_usable_data_fails_honestly_and_scheduler_recovers(tmp_path):
    """Owner 2026-12-04 accepts framework traceback for a wholly unable run."""
    root, outcomes, events, records = run_scheduler_case("unavailable", tmp_path)
    assert [job["status"] for job in outcomes] == ["failed", "complete"]
    assert not [
        e for e in events if e["kind"] in ("network_rejected", "unexpected_bhe_path")
    ]
    assert not [
        e for e in events if e["kind"] == "upload_accepted" and e["job_id"] == FIRST_JOB
    ]
    assert any(
        e["kind"] == "upload_accepted" and e["job_id"] == RECOVERY_JOB for e in events
    )
    ends = [e for e in events if e["kind"] == "job_end"]
    assert not ends[0]["output_files"]
    assert any('"outcome": "unable to collect"' in r["message"] for r in records)
    assert any("Collection subprocess failed." == r["message"] for r in records)
    assert any(
        "Collection worker failed" == r["message"] and r.get("exception")
        for r in records
    )
    assert all(
        not r.get("exception")
        for r in records
        if r["logger"].startswith("openhound_aws")
    )
    assert "synthetic-secret-provider-response" not in "\n".join(
        p.read_text() for p in root.glob("process-*")
    )
    assert (
        "synthetic-secret-provider-response" not in (root / "console.log").read_text()
    )


def test_delayed_read_settles_before_summary_and_next_scope(tmp_path):
    root, outcomes, events, records = run_scheduler_case(
        "delayed", tmp_path, settings={"OHAWS_REPRO_MULTI_REGION": "1"}
    )
    assert [job["status"] for job in outcomes] == ["complete", "complete"]
    assert not [
        e for e in events if e["kind"] in ("network_rejected", "unexpected_bhe_path")
    ]
    summary = next(
        e
        for e in events
        if e["kind"] == "log" and e["message"].startswith("AWS collection summary:")
    )
    finished = [e for e in events if e["kind"] == "delayed_read_finished"]
    assert finished
    assert all(e["time_ns"] < summary["time_ns"] for e in finished)
    assert any(
        "operation=kms:ListAliases" in r["message"] and "count=1" in r["message"]
        for r in records
    )
    assert not any(r.get("exception") for r in records)
    assert not any("still alive" in r["message"] for r in records)
    assert all(
        "Traceback (most recent call last)" not in p.read_text()
        for p in root.glob("process-*")
    )


@pytest.mark.parametrize("case", ["cloudformation", "ec2"])
def test_direct_cli_retains_partial_output_without_tracebacks(case, tmp_path):
    import gzip
    import json

    root, _, events, records = run_scheduler_case(
        case, tmp_path, run_name=f"cli-{case}", settings={"OHAWS_REPRO_CLI": "1"}
    )
    assert not [
        e for e in events if e["kind"] in ("network_rejected", "unexpected_bhe_path")
    ]
    assert any(e["kind"] == "fault" for e in events)
    rows = []
    for path in (root / "output").rglob("*.jsonl.gz"):
        with gzip.open(path, "rt") as stream:
            rows += [json.loads(line) for line in stream]
    assert {r.get("account_id") for r in rows if "account_id" in r} >= {
        ACCOUNT,
        OTHER_ACCOUNT,
    }
    assert any('"outcome": "partial"' in r["message"] for r in records)
    assert all(not r.get("exception") for r in records)
    assert "Traceback (most recent call last)" not in (root / "console.log").read_text()
    assert all(
        "Traceback (most recent call last)" not in p.read_text()
        for p in root.glob("process-*")
    )
