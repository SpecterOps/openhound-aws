"""Registry contract: real AWS registrations, synthetic provider inputs only.

Each observed SDK operation, paginator setup, late page and cleanup is failed
separately. Pure projections have no SDK/deferred/cleanup sites; they exercise
model and item isolation without fabricated AWS operations.
"""

import ast
import inspect
import json
import logging
import pkgutil
from importlib import import_module

import dlt
import pytest
from collection_registry_fixtures import ACCOUNTS, FIXTURES, REGIONS, fixture

from openhound_aws import resources
from openhound_aws.collection_errors import (
    CollectionFailures,
    CollectionScope,
    bind_scope,
    collection_scope,
    run_failures,
)
from openhound_aws.collection_execution import collection_unit
from openhound_aws.main import app
from openhound_aws.resources.common import ReadErrors, safe_defer

for module in pkgutil.iter_modules(resources.__path__):
    import_module(f"{resources.__name__}.{module.name}")
REGISTRY = {
    inspect.unwrap(r.__wrapped__).__name__: r
    for r in app.dlt_resources
    if inspect.unwrap(r.__wrapped__).__module__.startswith(resources.__name__ + ".")
}
ROOTS = {
    "accounts",
    "organizations",
    "service_control_policies",
    "resource_control_policies",
}
SCOPES = [(a, r) for a in ACCOUNTS for r in REGIONS]


def model_for(resource):
    function = inspect.unwrap(resource.__wrapped__)
    tree = ast.parse(inspect.getsource(function))
    for decorator in tree.body[0].decorator_list:
        for keyword in getattr(decorator, "keywords", []):
            if keyword.arg == "columns":
                return function.__globals__[keyword.value.id]
    raise AssertionError(f"Registration has no column fixture: {function.__name__}")


def collect(name, account, region, fault=None, failures=None, item_fault=False):
    upstream, args, events = fixture(name, account, region, fault, failures, item_fault)
    resource = REGISTRY[name]
    if name in ROOTS:
        stream = resource(**args)
    else:
        stream = dlt.resource([upstream], name="registry_input") | resource(**args)
    token = run_failures.set(failures)
    try:
        rows = list(stream)
    finally:
        run_failures.reset(token)
    return rows, events


def encoded(rows):
    return [
        json.dumps(
            row.model_dump(mode="json", by_alias=True)
            if hasattr(row, "model_dump")
            else row,
            sort_keys=True,
        )
        for row in rows
    ]


def test_registry_has_explicit_fixtures():
    assert set(REGISTRY) == FIXTURES, "Every added registration needs a real fixture"


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_registered_collection_boundary_contract(name, monkeypatch, caplog):
    assert name in FIXTURES, f"Missing fixture for {name}"
    caplog.set_level(logging.INFO)
    baseline, traces = {}, {}
    for unit in SCOPES:
        failures = CollectionFailures()
        baseline[unit], traces[unit] = collect(name, *unit, failures=failures)
        assert baseline[unit], (name, unit, caplog.text)
        assert not failures.calls, (name, unit, failures.calls, caplog.text)
    operations = list(dict.fromkeys(op for op, _ in traces[SCOPES[0]]))
    for operation in operations:
        calls, injected = 0, False
        failed_kwargs = {}
        target = 2 if sum(op == operation for op, _ in traces[SCOPES[0]]) >= 3 else 1
        failures = CollectionFailures()
        results, events = {}, {}

        def fault(op, kwargs, operation=operation, target=target):
            nonlocal calls, injected, failed_kwargs
            if op == operation:
                calls += 1
                if calls == target:
                    injected = True
                    failed_kwargs = kwargs
                    raise RuntimeError("synthetic-secret-registry-fault")

        for unit in SCOPES:
            results[unit], events[unit] = collect(
                name, *unit, fault if unit == SCOPES[0] else None, failures
            )
        assert injected, (name, operation)
        for unit in SCOPES[1:]:
            assert encoded(results[unit]) == encoded(baseline[unit]), (
                name,
                operation,
                unit,
            )
        assert sum(failures.calls.values()) == 1, (name, operation, failures.calls)
        key = next(iter(failures.calls))
        assert key[1] == "RuntimeError" and key[2] == ACCOUNTS[0], (
            name,
            operation,
            key,
        )
        assert key[3] in {REGIONS[0], "global"}, (name, operation, key)
        identities = [
            v
            for k, v in failed_kwargs.items()
            if k
            in {
                "KeyId",
                "ResourceId",
                "FunctionName",
                "Resource",
                "Bucket",
                "SAMLProviderArn",
                "OpenIDConnectProviderArn",
                "PolicyId",
                "principalArn",
                "nodegroupName",
                "associationId",
                "name",
                "StackSetName",
            }
        ]
        if identities:
            assert str(identities[0]) in key[4], (name, operation, key, failed_kwargs)
        if (
            target == 2
            and not operation.startswith(("setup:", "page:"))
            and operation != "close"
        ):
            assert events[SCOPES[0]] == traces[SCOPES[0]], (
                name,
                operation,
                events[SCOPES[0]],
                traces[SCOPES[0]],
            )
        if operation.startswith("page:") or operation == "close":
            assert len(results[SCOPES[0]]) == len(baseline[SCOPES[0]]), (
                name,
                operation,
            )
        elif not operation.startswith("setup:") and target == 2:
            assert len(results[SCOPES[0]]) >= len(baseline[SCOPES[0]]) - 1, (
                name,
                operation,
            )
            expected_later = [op for op, _ in traces[SCOPES[0]]][
                [op for op, _ in traces[SCOPES[0]]].index(operation) + 1 :
            ]
            assert set(expected_later) <= {op for op, _ in events[SCOPES[0]]}, (
                name,
                operation,
            )
        assert "synthetic-secret" not in caplog.text
        assert all(r.exc_info is None for r in caplog.records)
    model = model_for(REGISTRY[name])
    original = model.model_validate
    injected, failed_identity = False, None
    failures = CollectionFailures()

    def validate(value, *args, **kwargs):
        nonlocal injected, failed_identity
        scope = collection_scope.get()
        if not injected and scope is not None and scope.account == ACCOUNTS[0]:
            injected = True
            from openhound_aws.collection_execution import resource_identifier

            failed_identity = resource_identifier(value)
            raise RuntimeError("synthetic-secret-validation")
        return original(value, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(model, "model_validate", validate)
        for unit in SCOPES:
            rows, _ = collect(name, *unit, failures=failures)
            if unit != SCOPES[0]:
                assert encoded(rows) == encoded(baseline[unit]), (name, "model", unit)
    assert injected, name
    assert sum(failures.calls.values()) == 1, (name, "model", failures.calls)
    key = next(iter(failures.calls))
    assert key[2] == ACCOUNTS[0], (name, key)
    if failed_identity is not None:
        assert key[4].endswith(failed_identity), (name, key, failed_identity)
    assert "synthetic-secret" not in caplog.text


def test_item_scope_is_shared_by_deferred_work_and_cleanup(caplog):
    failures = CollectionFailures()
    scope = CollectionScope(
        failures=failures,
        account=ACCOUNTS[0],
        region=REGIONS[0],
        service="eks",
        resource="parent",
    )
    with caplog.at_level(logging.INFO), bind_scope(scope):
        with collection_unit(resource="broken"):

            @safe_defer
            def read():
                raise RuntimeError("synthetic-secret")

            deferred = read()
        assert deferred() is None
    assert [key[4] for key in failures.calls] == ["parent -> broken"]


def test_optional_read_scope_is_shared_by_client_cleanup(caplog):
    from contextlib import ExitStack
    from types import SimpleNamespace

    from openhound_aws.collection_execution import collection_client, resource_cleanup

    failures = CollectionFailures()
    scope = CollectionScope(
        failures=failures, account=ACCOUNTS[0], region=REGIONS[0], service="eks"
    )

    def close():
        raise RuntimeError("synthetic-secret")

    ctx = SimpleNamespace(
        session=SimpleNamespace(client=lambda *a, **kw: SimpleNamespace(close=close))
    )
    with caplog.at_level(logging.INFO), bind_scope(scope), ExitStack() as cleanup:
        token = resource_cleanup.set(cleanup)
        try:
            with ReadErrors("broken", "eks").capture(
                "details", operation="DescribeCluster"
            ):
                collection_client(ctx, "eks")
        finally:
            resource_cleanup.reset(token)
    assert [key[4] for key in failures.calls] == ["broken"]


# Registrations with provider dictionary items; strings and single-row/local
# projections use their actual model boundary above. Deferred EKS child strings
# additionally have the maintained reviewer client/validation/cleanup probes.
ITEM_INVENTORIES = {
    "cloudformation_stacks",
    "cloudformation_stack_resources",
    "cloudformation_stack_sets",
    "ec2_instances",
    "gaad",
    "kms_keys",
    "lambda_functions",
    "resources",
    "s3_objects",
    "ssm_parameters",
    "ssm_managed_instances",
    "saml_providers",
    "oidc_providers",
    "s3_buckets",
}


@pytest.mark.parametrize("name", sorted(ITEM_INVENTORIES))
def test_registered_item_failure_retains_siblings(name, caplog):
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    for unit in SCOPES:
        baseline, _ = collect(name, *unit, failures=CollectionFailures())
        rows, events = collect(
            name, *unit, failures=failures, item_fault=unit == SCOPES[0]
        )
        if unit != SCOPES[0]:
            assert encoded(rows) == encoded(baseline)
        else:
            assert any(op == "item-fault" for op, _ in events), name
            # GAAD retains a composite page; KMS retains keys when only an alias
            # fails. Every other inventory loses only the failed item.
            assert len(rows) >= len(baseline) - 1, (name, len(rows), len(baseline))
    assert sum(failures.calls.values()) == 1, (name, failures.calls)
    key = next(iter(failures.calls))
    assert key[2] == ACCOUNTS[0] and key[3] in {REGIONS[0], "global"}, (name, key)
    assert "broken" in key[4], (name, key)
    assert "synthetic-secret" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)
