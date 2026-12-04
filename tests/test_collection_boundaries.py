"""Collection failures are isolated; cancellation remains control flow."""

import logging
from concurrent.futures import CancelledError, Future

import dlt
import pytest

from openhound_aws.asset import AWSOpenHound
from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion
from openhound_aws.resources.common import ReadErrors, safe_defer


@pytest.mark.parametrize("failure", [CancelledError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("wrapped", [False, True])
def test_optional_read_capture_preserves_control_flow(failure, wrapped):
    errors = ReadErrors("arn:aws:kms:us-east-1:111111111111:key/test", "kms")
    signal = failure()
    with (
        pytest.raises(failure) as raised,
        errors.capture("grants", operation="ListGrants"),
    ):
        if wrapped:
            try:
                raise signal
            except BaseException as cause:
                raise RuntimeError("synthetic-secret") from cause
        raise signal
    assert raised.value is signal
    assert errors.fields == {}


@pytest.mark.parametrize("failure", [RuntimeError, ValueError, OSError])
def test_deferred_ordinary_failure_continues(failure, caplog):
    @safe_defer
    def read():
        raise failure("synthetic-secret")

    with caplog.at_level(logging.INFO):
        assert read()() is None
    assert failure.__name__ in caplog.text
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize("failure", [CancelledError, KeyboardInterrupt, SystemExit])
def test_deferred_control_flow_propagates(failure):
    @safe_defer
    def read():
        raise failure()

    with pytest.raises(failure):
        read()()


def test_future_failure_preserves_records_and_later_scopes(caplog):
    app = AWSOpenHound("future_fault")

    class Auth(dict):
        failures = CollectionFailures()

    auth = Auth()

    @app.transformer(name="future_faults")
    def read(region, auth):
        yield {"id": f"{region.account_id}/{region.region_name}/before"}
        future = Future()
        future.set_exception(RuntimeError("synthetic-secret"))
        yield future.result
        yield {"id": f"{region.account_id}/{region.region_name}/after"}

    scopes = [
        (a, r)
        for a in ("111111111111", "222222222222")
        for r in ("us-east-1", "eu-west-1")
    ]
    regions = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a, r in scopes], name="future_regions"
    )
    with caplog.at_level(logging.INFO):
        rows = list(regions | read(auth))
        auth.failures.log_summary()
    assert {row["id"] for row in rows} == {
        f"{a}/{r}/{suffix}" for a, r in scopes for suffix in ("before", "after")
    }
    assert len([r for r in caplog.records if r.message.endswith(" count=1")]) == 4
    assert "synthetic-secret" not in caplog.text


def test_bad_model_does_not_discard_later_items(caplog):
    from pydantic import BaseModel, field_validator

    class Row(BaseModel):
        id: int

        @field_validator("id")
        @classmethod
        def check_id(cls, value):
            if value == 2:
                raise RuntimeError("synthetic-secret")
            return value

    app = AWSOpenHound("model_fault")

    @app.resource(columns=Row)
    def records():
        yield {"id": 1}
        yield {"id": 2}
        yield {"id": 3}

    with caplog.at_level(logging.INFO):
        rows = list(records)
    assert [row.id if hasattr(row, "id") else row["id"] for row in rows] == [1, 3]
    assert "RuntimeError" in caplog.text
    assert "synthetic-secret" not in caplog.text


def test_source_drains_regions_deferred_reads_and_cleanup(
    monkeypatch, tmp_path, caplog
):
    """Real source topology: no unfinished generator/deferred read crosses regions."""
    import threading
    from types import SimpleNamespace

    from openhound.core.app import Contract
    from openhound.core.progress import Progress

    from openhound_aws import main, source
    from openhound_aws.auth import AWSAuth

    events = []
    accounts = {
        "111111111111": ["us-east-1", "eu-west-1"],
        "222222222222": ["ap-south-1", "us-east-1"],
    }
    auth = AWSAuth(tmp_path / "unused")
    auth._loaded = True

    class Discovery:
        def __init__(self, account):
            self.account = account

        def describe_regions(self, **kwargs):
            return {"Regions": [{"RegionName": r} for r in accounts[self.account]]}

        def close(self):
            events.append(("discovery_closed", self.account))

    for account in accounts:
        auth._contexts[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(
                region_name="us-east-1",
                client=lambda *a, account=account, **kw: Discovery(account),
            ),
        )
    monkeypatch.setattr(source, "AWSAuth", lambda *a, **kw: auth)
    monkeypatch.setenv(
        "SOURCES__SOURCE__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(tmp_path / "config")
    )
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setenv("SOURCES__SOURCE__AWS__BUCKET_POLICY__INCLUDE", "false")

    app = AWSOpenHound("scoped_execution")

    @app.transformer(name="scoped_execution", parallelized=True)
    def work(region, auth):
        unit = (region.account_id, region.region_name)
        events.append(("start", *unit))

        @safe_defer
        def detail():
            events.append(("deferred", *unit))
            assert threading.current_thread() is threading.main_thread()
            if unit == ("111111111111", "us-east-1"):
                raise RuntimeError("synthetic-secret")
            return {"unit": "/".join(unit)}

        try:
            yield {"unit": "/".join(unit)}
            yield detail()
        finally:
            events.append(("end", *unit))

    def group(regions, auth):
        return (regions | work(auth),)

    monkeypatch.setattr(source, "ec2_resources", group)
    for name in (
        "kms_resources",
        "lambda_resources",
        "ssm_resources",
        "cloudformation_resources",
        "s3_resources",
        "eks_resources",
    ):
        monkeypatch.setattr(source, name, lambda *a, **kw: ())

    @app.transformer(name="global_execution")
    def global_work(account):
        events.append(("global", account.account_id))
        yield {"account": account.account_id}

    monkeypatch.setattr(
        source, "iam_resources", lambda accounts, auth: (accounts | global_work,)
    )
    monkeypatch.setattr(source, "organization_resources", lambda auth: ())

    with caplog.at_level(logging.INFO):
        result = main.app.collector(
            output_path=tmp_path / "output",
            resources=None,
            progress=Progress.log,
            tables_contract=Contract.evolve,
            columns_contract=Contract.evolve,
            data_type_contract=Contract.discard_row,
        )
    assert not result.has_failed_jobs
    regional = [e for e in events if e[0] in ("start", "deferred", "end")]
    expected = {(a, r) for a, regions in accounts.items() for r in regions}
    assert {e[1:] for e in regional} == expected
    assert len(regional) == 3 * len(expected)
    for i in range(0, len(regional), 3):
        assert [e[0] for e in regional[i : i + 3]] == ["start", "deferred", "end"]
        assert len({e[1:] for e in regional[i : i + 3]}) == 1
    assert sorted(e[1] for e in events if e[0] == "global") == sorted(accounts)
    assert sorted(e[1] for e in events if e[0] == "discovery_closed") == sorted(
        accounts
    )
    assert '"outcome": "partial"' in caplog.text
    assert '"complete": ["222222222222"]' in caplog.text
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize("phase", ["client", "page", "item", "cleanup"])
def test_resource_boundaries_continue_independent_scopes(phase, caplog):
    from types import SimpleNamespace

    from openhound_aws.resources.ec2 import ec2_instances

    class Auth(dict):
        failures = CollectionFailures()

    auth = Auth()
    reached = []
    scopes = [
        (a, r)
        for a in ("111111111111", "222222222222")
        for r in ("us-east-1", "eu-west-1")
    ]
    failed = scopes[0]

    class BrokenItem(dict):
        def get(self, key, *args):
            raise RuntimeError("synthetic-secret")

    for account, _ in scopes:

        def client(service, region_name, account=account, **kwargs):
            unit = (account, region_name)
            reached.append(unit)
            if phase == "client" and unit == failed:
                raise RuntimeError("synthetic-secret")

            def pages():
                instances = (
                    [BrokenItem()] if phase == "item" and unit == failed else []
                ) + [{"InstanceId": "i-before"}]
                yield {"Reservations": [{"Instances": instances}]}
                if phase == "page" and unit == failed:
                    raise RuntimeError("synthetic-secret")
                yield {"Reservations": [{"Instances": [{"InstanceId": "i-after"}]}]}

            def close():
                if phase == "cleanup" and unit == failed:
                    raise RuntimeError("synthetic-secret")

            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(paginate=pages), close=close
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    regions = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a, r in scopes], name="fault_regions"
    )
    with caplog.at_level(logging.INFO):
        rows = list(regions | ec2_instances(auth))
        auth.failures.log_summary()
    assert set(reached) == set(scopes)
    assert {(row.account_id, row.region) for row in rows} == (
        set(scopes) - ({failed} if phase == "client" else set())
    )
    assert len(auth.failures.calls) == 1
    key, count = next(iter(auth.failures.calls.items()))
    assert key[1:4] == ("RuntimeError", *failed)
    assert count == 1
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize("service", ["ssm", "cloudformation"])
@pytest.mark.parametrize("category", ["unexpected", "nonpermission", "connect", "read"])
def test_same_error_in_detail_reads_retains_identity_and_continues(
    service, category, caplog
):
    from importlib import import_module
    from types import SimpleNamespace

    from botocore.exceptions import ClientError, ConnectTimeoutError, ReadTimeoutError

    class Auth(dict):
        failures = CollectionFailures()

    auth = Auth()
    accounts = ("111111111111", "222222222222")
    regions = ("us-east-1", "eu-west-1")
    operation = "ListTagsForResource" if service == "ssm" else "DescribeStackSet"
    code = {
        "unexpected": "RuntimeError",
        "nonpermission": "InternalError",
        "connect": "ConnectTimeoutError",
        "read": "ReadTimeoutError",
    }[category]

    def fail():
        if category == "unexpected":
            raise RuntimeError("synthetic-secret")
        if category == "nonpermission":
            raise ClientError(
                {"Error": {"Code": code, "Message": "synthetic-secret"}}, operation
            )
        raise (ConnectTimeoutError if category == "connect" else ReadTimeoutError)(
            endpoint_url="https://synthetic-secret.invalid"
        )

    for account in accounts:

        def client(service_name, region_name, account=account, **kwargs):
            def paginate(**kwargs):
                if service == "ssm":
                    yield {
                        "Parameters": [
                            {"Name": name, "Type": "String"} for name in ("one", "two")
                        ]
                    }
                else:
                    yield {
                        "Summaries": [
                            {"StackSetName": name, "StackSetId": name}
                            for name in ("one", "two")
                        ]
                    }

            def tags(ResourceId, **kwargs):
                if (account, region_name, ResourceId) == (
                    accounts[0],
                    regions[0],
                    "one",
                ):
                    fail()
                return {"TagList": []}

            def detail(StackSetName, **kwargs):
                if (account, region_name, StackSetName) == (
                    accounts[0],
                    regions[0],
                    "one",
                ):
                    fail()
                return {
                    "StackSet": {
                        "StackSetName": StackSetName,
                        "StackSetARN": f"arn:aws:cloudformation:{region_name}:{account}:stackset/{StackSetName}",
                    }
                }

            return SimpleNamespace(
                get_paginator=lambda op: SimpleNamespace(paginate=paginate),
                list_tags_for_resource=tags,
                describe_stack_set=detail,
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    seeds = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a in accounts for r in regions],
        name="detail_regions",
    )
    name = "ssm_parameters" if service == "ssm" else "cloudformation_stack_sets"
    resource = getattr(import_module("openhound_aws.resources." + service), name)
    with caplog.at_level(logging.INFO):
        rows = list(seeds | resource(auth))
        auth.failures.log_summary()
    assert len(rows) == 8
    partial = [row for row in rows if row.collection_partial]
    assert len(partial) == 1
    assert partial[0].account_id == accounts[0] and partial[0].region == regions[0]
    assert partial[0].unknown_attributes == (
        ["tags"] if service == "ssm" else ["stack_set_details"]
    )
    assert len(auth.failures.calls) == 1
    key, count = next(iter(auth.failures.calls.items()))
    assert key[:4] == (f"{service}:{operation}", code, accounts[0], regions[0])
    assert count == 1
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize(
    "signal", [None, CancelledError, KeyboardInterrupt, SystemExit]
)
def test_generator_close_reports_failure_but_preserves_cancellation(signal, caplog):
    app = AWSOpenHound("close_test")

    @app.resource(name="close_test")
    def read():
        try:
            yield {"id": 1}
            yield {"id": 2}
        finally:
            raise (signal() if signal else RuntimeError("synthetic-secret"))

    iterator = read.__wrapped__()
    assert next(iterator) == {"id": 1}
    with caplog.at_level(logging.INFO):
        if signal:
            with pytest.raises(signal):
                iterator.close()
        else:
            iterator.close()
            assert "operation=" in caplog.text and "CloseIterator" in caplog.text
    assert "synthetic-secret" not in caplog.text


def test_policy_filter_failure_does_not_discard_valid_siblings(caplog):
    from openhound_aws.resources.iam import _unique_aws_managed_policies

    keep = _unique_aws_managed_policies()
    good = {"IsAWSManaged": True, "Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
    with caplog.at_level(logging.INFO):
        assert [p for p in [{}, good, good] if keep(p)] == [good]
    assert "KeyError" in caplog.text


def test_resource_group_setup_failure_keeps_independent_inventory(
    monkeypatch, tmp_path, caplog
):
    from types import SimpleNamespace

    from openhound_aws import source
    from openhound_aws.auth import AWSCredentials, BucketPolicyConfiguration
    from openhound_aws.models import Account

    auth = SimpleNamespace(failures=CollectionFailures())
    monkeypatch.setattr(source, "AWSAuth", lambda *a, **kw: auth)
    monkeypatch.setattr(
        source,
        "account_resources",
        lambda auth: (
            dlt.resource([Account(AccountId="111111111111")], name="accounts"),
            dlt.resource(
                [AWSRegion(AccountId="111111111111", RegionName="us-east-1")],
                name="regions",
            ),
        ),
    )

    def fail(*args):
        raise RuntimeError("synthetic-secret")

    monkeypatch.setattr(source, "ec2_resources", fail)
    for name in (
        "kms_resources",
        "lambda_resources",
        "ssm_resources",
        "cloudformation_resources",
        "s3_resources",
        "eks_resources",
        "iam_resources",
    ):
        monkeypatch.setattr(source, name, lambda *a, **kw: ())
    monkeypatch.setattr(
        source,
        "organization_resources",
        lambda auth: (dlt.resource([{"kept": True}], name="independent"),),
    )
    with caplog.at_level(logging.INFO):
        rows = list(
            source.source(
                credentials=AWSCredentials(aws_config_file=str(tmp_path / "config")),
                bucket_policy=BucketPolicyConfiguration(include=False),
            )
        )
    assert {"kept": True} in rows
    assert len(auth.failures.calls) == 1
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize("keyword", [False, True])
@pytest.mark.parametrize("lookup_failure", [False, True])
def test_paginator_setup_includes_method_discovery_and_requested_operation(
    keyword, lookup_failure, caplog
):
    from openhound_aws.collection_errors import CollectionScope, bind_scope
    from openhound_aws.collection_execution import CollectionClient, collection_unit

    class Client:
        @property
        def get_paginator(self):
            if lookup_failure:
                raise RuntimeError("synthetic-secret-factory-lookup")

            def setup(operation_name):
                raise RuntimeError("synthetic-secret-factory-call")

            return setup

    failures = CollectionFailures()
    scope = CollectionScope(
        failures=failures, service="ec2", account="111111111111", region="us-east-1"
    )
    with caplog.at_level(logging.INFO), bind_scope(scope), collection_unit():
        client = CollectionClient(Client(), "ec2")
        if keyword:
            client.get_paginator(operation_name="describe_instances")
        else:
            client.get_paginator("describe_instances")
    assert failures.calls == {
        (
            "ec2:DescribeInstances",
            "RuntimeError",
            "111111111111",
            "us-east-1",
            "unknown",
        ): 1
    }
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize("signal", [CancelledError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("wrapped", [False, True])
def test_client_cleanup_discovery_preserves_control_flow(signal, wrapped):
    from openhound_aws.collection_execution import close_collection_resource

    error = signal()

    class Client:
        @property
        def close(self):
            if wrapped:
                raise RuntimeError("synthetic-secret-cancel-lookup") from error
            raise error

    with pytest.raises(signal) as raised:
        close_collection_resource(Client(), "sts", method="close")
    assert raised.value is error
