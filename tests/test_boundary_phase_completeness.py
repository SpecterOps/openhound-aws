"""OHAWS-72 audit correction: factory, projection and cleanup-discovery phases.

Adopt in tests/ and run with:
uv run --no-sync pytest -q tests/test_boundary_phase_completeness.py --tb=short
Budget: every registered synthetic fixture, two accounts x two regions, three
items per inventory. Authentication uses two profiles and no AWS/network calls.
"""

import json
import logging
from types import SimpleNamespace

import pytest
from collection_registry_fixtures import ACCOUNTS, REGIONS
from test_collection_registry import REGISTRY, SCOPES, collect, encoded

from openhound_aws.collection_errors import CollectionFailures


def paginator_cases():
    cases = []
    for name in sorted(REGISTRY):
        _, events = collect(name, *SCOPES[0], failures=CollectionFailures())
        operations = list(
            dict.fromkeys(op[6:] for op, _ in events if op.startswith("setup:"))
        )
        cases.extend((name, operation) for operation in (operations or [None]))
    return cases


@pytest.mark.parametrize("name,operation", paginator_cases())
def test_paginator_factory_failure_reports_the_requested_operation(
    name, operation, caplog
):
    caplog.set_level(logging.INFO)
    if operation is None:
        # An executing control, rather than a skipped registration.
        rows, _ = collect(name, *SCOPES[0], failures=CollectionFailures())
        assert rows
        return
    injected = False

    def fault(op, arguments):
        nonlocal injected
        if not injected and op == "setup:" + operation:
            injected = True
            raise RuntimeError("synthetic-secret-factory")

    failures = CollectionFailures()
    collect(name, *SCOPES[0], fault=fault, failures=failures)
    assert injected
    assert sum(failures.calls.values()) == 1, (name, operation, failures.calls)
    expected = "".join(part[0].upper() + part[1:] for part in operation.split("_"))
    key = next(iter(failures.calls))
    assert key[2] == ACCOUNTS[0] and key[3] in {REGIONS[0], "global"}
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    for unit in SCOPES[1:]:
        healthy, _ = collect(name, *unit, failures=CollectionFailures())
        continued, _ = collect(name, *unit, failures=failures)
        assert encoded(continued) == encoded(healthy)
    assert key[0].rsplit(":", 1)[-1] == expected, (name, operation, key)


class BadProjection(dict):
    def __iter__(self):
        return super().__iter__()

    def keys(self):
        raise RuntimeError("synthetic-secret-projection")


@pytest.mark.parametrize(
    "name,operation,envelope,argument",
    [
        (
            "eks_cluster_access_entries",
            "describe_access_entry",
            "accessEntry",
            "principalArn",
        ),
        ("eks_node_groups", "describe_nodegroup", "nodegroup", "nodegroupName"),
    ],
)
@pytest.mark.parametrize("inject_fault", [False, True])
def test_detail_projection_retains_the_known_child(
    name, operation, envelope, argument, inject_fault, monkeypatch, caplog
):
    import test_collection_registry as registry

    original_fixture = registry.fixture
    failures = CollectionFailures()
    injected = False
    all_events = {}
    caplog.set_level(logging.INFO)

    def fixture(*args, **kwargs):
        upstream, options, events = original_fixture(*args, **kwargs)
        unit = tuple(args[1:3])
        all_events[unit] = events
        context = options["auth"][unit[0]]
        original_client = context.session.client

        class Client:
            def __init__(self, wrapped):
                self.wrapped = wrapped

            def __getattr__(self, method):
                target = getattr(self.wrapped, method)
                if method != operation:
                    return target

                def call(**arguments):
                    nonlocal injected
                    response = target(**arguments)
                    if (
                        inject_fault
                        and unit == SCOPES[0]
                        and arguments[argument].endswith("broken")
                    ):
                        injected = True
                        response = {
                            **response,
                            envelope: BadProjection(response[envelope]),
                        }
                    return response

                return call

        context.session.client = lambda *a, **kw: Client(original_client(*a, **kw))
        return upstream, options, events

    baseline = {
        unit: collect(name, *unit, failures=CollectionFailures())[0] for unit in SCOPES
    }
    with monkeypatch.context() as patch:
        patch.setattr(registry, "fixture", fixture)
        results = {unit: collect(name, *unit, failures=failures)[0] for unit in SCOPES}
    assert injected == inject_fault
    assert sum(failures.calls.values()) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    for unit in SCOPES[1:]:
        assert encoded(results[unit]) == encoded(baseline[unit])
    if name == "eks_cluster_access_entries":
        assert any(
            op == "list_associated_access_policies"
            and kw["principalArn"].endswith("broken")
            for op, kw in all_events[SCOPES[0]]
        )
    assert len(results[SCOPES[0]]) == len(baseline[SCOPES[0]]), (
        "Processing one detail response must preserve the known inventory child and independent reads"
    )
    assert sum(row.collection_partial for row in results[SCOPES[0]]) == int(
        inject_fault
    )
    if inject_fault:
        key = next(iter(failures.calls))
        assert key[2:4] == SCOPES[0] and "broken" in key[4]
        expected = "".join(p[0].upper() + p[1:] for p in operation.split("_"))
        assert key[0] == "eks:" + expected


@pytest.mark.parametrize("inject_fault", [False, True])
def test_auth_cleanup_lookup_cannot_discard_an_authenticated_account(
    inject_fault, monkeypatch, tmp_path, caplog
):
    import openhound_aws.auth as auth_module

    path = tmp_path / "config"
    path.write_text(
        "\n".join(
            f"[profile fixture-{account}]\nregion = us-east-1\n"
            f"role_arn = arn:aws:iam::{account}:role/Collector\n"
            "bloodhound_collect = true\n"
            for account in ACCOUNTS
        )
    )
    reached = []

    def session(config_file, profile_name, **kwargs):
        account = profile_name.removeprefix("fixture-")

        class STS:
            def get_caller_identity(self):
                reached.append(account)
                return {"Account": account}

            @property
            def close(self):
                if inject_fault and account == ACCOUNTS[0]:
                    raise RuntimeError("synthetic-secret-close-discovery")
                return lambda: None

        return SimpleNamespace(region_name=REGIONS[0], client=lambda *a, **kw: STS())

    monkeypatch.setattr(auth_module, "profile_session", session)
    auth = auth_module.AWSAuth(path)
    caplog.set_level(logging.INFO)
    contexts = list(auth.contexts)
    auth.log_summary()
    assert set(reached) == set(ACCOUNTS)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    assert {ctx.account_id for ctx in contexts} == set(ACCOUNTS), (
        "A cleanup-discovery error must not remove a successful identity/session"
    )
    assert sum(auth.failures.calls.values()) == int(inject_fault)
    if inject_fault:
        key = next(iter(auth.failures.calls))
        assert key[:4] == ("sts:CloseClient", "RuntimeError", ACCOUNTS[0], "global")
        summary = json.loads(
            next(
                r.message.split("AWS collection summary: ", 1)[1]
                for r in caplog.records
                if r.message.startswith("AWS collection summary: ")
            )
        )
        assert summary["partial"] == [ACCOUNTS[0]]
        assert summary["complete"] == [ACCOUNTS[1]]
