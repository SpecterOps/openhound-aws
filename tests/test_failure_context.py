"""Review probes: exact failed identities survive model and cleanup boundaries.

Copy into tests/ and run with uv run --no-sync pytest -q
tests/test_failure_context.py --tb=short. Offline budget: two accounts,
two regions, four records per scope; two invalid records in one scope.
"""

import json
import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.auth import AWSAuth
from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion
from openhound_aws.resources.ec2 import ec2_instances
from openhound_aws.resources.lambda_function import lambda_functions

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("service", ["ec2", "lambda"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_model_failures_keep_each_known_resource(service, inject_fault, caplog):
    auth = Auth()
    expected_rows = set()
    expected_failures = set()
    for account in ACCOUNTS:

        def client(service_name, account=account, region_name=None, **kwargs):
            records = []
            for index, name in enumerate(("before", "bad-one", "bad-two", "after")):
                bad = (
                    inject_fault
                    and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                    and name.startswith("bad-")
                )
                if service == "ec2":
                    identity = f"i-{index:08d}"
                    arn = f"arn:aws:ec2:{region_name}:{account}:instance/{identity}"
                    record = {"InstanceId": identity}
                    if bad:
                        record["LaunchTime"] = "synthetic-secret-invalid-date"
                else:
                    arn = f"arn:aws:lambda:{region_name}:{account}:function/{name}"
                    record = {"FunctionArn": arn, "FunctionName": name}
                    if bad:
                        record["Timeout"] = "synthetic-secret-invalid-number"
                (expected_failures if bad else expected_rows).add(arn)
                records.append(record)
            page = (
                {"Reservations": [{"Instances": records}]}
                if service == "ec2"
                else {"Functions": records}
            )
            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(paginate=lambda: [page]),
                get_policy=lambda **kwargs: {},
                get_function_url_config=lambda **kwargs: {},
                list_tags=lambda **kwargs: {},
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    seeds = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a in ACCOUNTS for r in REGIONS],
        name="model_context_regions",
    )
    resource = ec2_instances if service == "ec2" else lambda_functions
    with caplog.at_level(logging.INFO):
        rows = list(seeds | resource(auth))
        auth.failures.log_summary()
    assert {row.arn for row in rows} == expected_rows
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    actual = {key[4] for key in auth.failures.calls}
    assert actual == expected_failures, (
        f"Known failed identities lost or merged: {auth.failures.calls}"
    )


@pytest.mark.parametrize("inject_fault", [False, True])
def test_auth_cleanup_keeps_known_account(inject_fault, monkeypatch, tmp_path, caplog):
    import openhound_aws.auth as auth_module

    config = tmp_path / "config"
    config.write_text(
        "\n".join(
            f"[profile fixture-{a}]\nregion = us-east-1\n"
            f"role_arn = arn:aws:iam::{a}:role/Collector\n"
            "bloodhound_collect = true\n"
            for a in ACCOUNTS
        )
    )

    def session(config_file, profile_name, **kwargs):
        account = profile_name.removeprefix("fixture-")

        def close():
            if inject_fault and account == ACCOUNTS[0]:
                raise RuntimeError("synthetic-secret-cleanup")

        return SimpleNamespace(
            region_name="us-east-1",
            client=lambda *a, **kw: SimpleNamespace(
                get_caller_identity=lambda: {"Account": account}, close=close
            ),
        )

    monkeypatch.setattr(auth_module, "profile_session", session)
    auth = AWSAuth(config)
    with caplog.at_level(logging.INFO):
        assert {context.account_id for context in auth.contexts} == set(ACCOUNTS)
        auth.log_summary()
    assert sum(auth.failures.calls.values()) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    summary = next(
        record.message.split("AWS collection summary: ", 1)[1]
        for record in caplog.records
        if record.message.startswith("AWS collection summary: ")
    )
    summary = json.loads(summary)
    if inject_fault:
        assert {key[2] for key in auth.failures.calls} == {ACCOUNTS[0]}, (
            auth.failures.calls
        )
        assert summary["partial"] == [ACCOUNTS[0]], summary
        assert summary["complete"] == [ACCOUNTS[1]], summary
    else:
        assert summary["complete"] == list(ACCOUNTS)
        assert summary["partial"] == []
