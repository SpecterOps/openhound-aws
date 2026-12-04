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
from collection_registry_fixtures import (
    ACCOUNTS,
    FIXTURES,
    LABELS,
    REGIONS,
    expected_model_identity,
    fixture,
)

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


def collect(
    name,
    account,
    region,
    fault=None,
    failures=None,
    item_fault=False,
    page_fault=None,
    response_fault=None,
    cleanup_lookup_fault=None,
):
    upstream, args, events = fixture(
        name,
        account,
        region,
        fault,
        failures,
        item_fault,
        page_fault,
        response_fault=response_fault,
        cleanup_lookup_fault=cleanup_lookup_fault,
    )
    resource = REGISTRY[name]
    if name in ROOTS:
        stream = resource(**args)
    else:
        stream = dlt.resource([upstream], name="registry_input") | resource(**args)
    if name == "policies":
        from openhound_aws.resources.iam import _unique_aws_managed_policies

        stream.add_filter(_unique_aws_managed_policies())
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
        if (
            operation == "client"
            and sum(op == operation for op, _ in traces[SCOPES[0]]) >= 4
        ):
            target = 3  # Discovery, before, then the failed child client.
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
        if operation.startswith(("setup:", "page:")):
            requested = operation.split(":", 1)[1]
            expected = "".join(p[:1].upper() + p[1:] for p in requested.split("_"))
            assert key[0].rsplit(":", 1)[-1] == expected, (name, operation, key)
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
            and operation not in {"close", "client"}
        ):
            # A failed bucket-location read legitimately changes the next client's
            # region to unknown. All independent reads and their arguments still
            # run; client count and lifetime must also remain the same.
            assert sum(op == "client" for op, _ in events[SCOPES[0]]) == sum(
                op == "client" for op, _ in traces[SCOPES[0]]
            )
            assert [e for e in events[SCOPES[0]] if e[0] != "client"] == [
                e for e in traces[SCOPES[0]] if e[0] != "client"
            ], (
                name,
                operation,
                events[SCOPES[0]],
                traces[SCOPES[0]],
            )
        if operation.startswith("setup:") and target == 2:
            # Losing one optional paginator must not skip the known resource's
            # other reads, later siblings or other enumeration operations.
            own = {operation, "page:" + operation.split(":", 1)[1]}
            assert [e for e in events[SCOPES[0]] if e[0] not in own] == [
                e for e in traces[SCOPES[0]] if e[0] not in own
            ], (name, operation)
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
        if (
            target == 2
            and operation not in {"close", "client"}
            and not operation.startswith("page:")
        ):
            supported = [
                row for row in results[SCOPES[0]] if hasattr(row, "collection_partial")
            ]
            if supported and len(results[SCOPES[0]]) == len(baseline[SCOPES[0]]):
                assert sum(row.collection_partial for row in supported) == 1, (
                    name,
                    operation,
                )
        assert "synthetic-secret" not in caplog.text
        assert all(r.exc_info is None for r in caplog.records)
    for operation in [op[5:] for op in operations if op.startswith("page:")]:
        failures = CollectionFailures()
        rows, events = collect(
            name, *SCOPES[0], failures=failures, page_fault=operation
        )
        assert any(op == "page-item-fault" for op, _ in events)
        assert sum(failures.calls.values()) == 1, (name, operation, failures.calls)
        key = next(iter(failures.calls))
        assert key[2] == ACCOUNTS[0] and key[3] in {REGIONS[0], "global"}
        # A malformed page is inserted *between* two copies of the healthy
        # provider page. Both earlier output and subsequent pages must survive.
        # Attribute-only pages change their owner's metadata, not row count.
        optional_pages = {
            "list_aliases",
            "list_grants",
            "list_resource_tags",
            "list_targets_for_policy",
            "list_accounts",
        }
        expected_count = len(baseline[SCOPES[0]]) * (
            1 if operation in optional_pages else 2
        )
        assert len(rows) == expected_count, (name, operation, len(rows), expected_count)
        for unit in SCOPES[1:]:
            later, _ = collect(name, *unit, failures=failures)
            assert encoded(later) == encoded(baseline[unit])
        assert len(failures.calls) == 1

    model = model_for(REGISTRY[name])
    original = model.model_validate
    injected = False
    validated_count = 0
    validation_target = 2 if len(baseline[SCOPES[0]]) >= 3 else 1
    failures = CollectionFailures()

    def validate(value, *args, **kwargs):
        nonlocal injected, validated_count
        scope = collection_scope.get()
        if not injected and scope is not None and scope.account == ACCOUNTS[0]:
            validated_count += 1
        if not injected and validated_count == validation_target:
            injected = True
            raise RuntimeError("synthetic-secret-validation")
        return original(value, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(model, "model_validate", validate)
        for unit in SCOPES:
            rows, _ = collect(name, *unit, failures=failures)
            expected = encoded(baseline[unit])
            if unit == SCOPES[0]:
                expected.pop(validation_target - 1)
            assert encoded(rows) == expected, (name, "model", unit)
    assert injected, name
    assert sum(failures.calls.values()) == 1, (name, "model", failures.calls)
    key = next(iter(failures.calls))
    assert key[2] == ACCOUNTS[0], (name, key)
    expected_identity = expected_model_identity(name, *SCOPES[0], validation_target - 1)
    assert key[4].endswith(expected_identity), (name, key, expected_identity)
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
    "users",
    "groups",
    "roles",
    "policies",
    "inline_policies",
    "permission_boundaries",
    "policy_attachments",
    "resource_identity",
    "kms_resource_policies",
    "lambda_resource_policies",
    "s3_resource_policies",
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
    assert (
        "broken"
        if name
        not in {
            "resource_identity",
            "kms_resource_policies",
            "lambda_resource_policies",
            "s3_resource_policies",
        }
        else "parent"
    ) in key[4], (name, key)
    assert "synthetic-secret" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)


@pytest.mark.parametrize(
    "field", ["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"]
)
def test_composite_model_validation_retains_independent_children(
    field, monkeypatch, caplog
):
    """Nested model items use the same mechanism as top-level registrations."""
    import collection_registry_fixtures as fixtures

    original = fixtures.gaad_page

    def page(account):
        value = original(account)
        if account == ACCOUNTS[0]:
            record = value[field][1]
            if field == "Policies":
                record["PolicyVersionList"] = [
                    {"VersionId": "before"},
                    {
                        "VersionId": "broken",
                        "IsDefaultVersion": "synthetic-secret-invalid-bool",
                    },
                    {"VersionId": "after"},
                ]
            else:
                title = {
                    "UserDetailList": "User",
                    "GroupDetailList": "Group",
                    "RoleDetailList": "Role",
                }[field]
                record[title + "PolicyList"] = [
                    {"PolicyName": "before", "PolicyDocument": {}},
                    {
                        "PolicyName": "broken",
                        "PolicyDocument": "synthetic-secret-invalid-document",
                    },
                    {"PolicyName": "after", "PolicyDocument": {}},
                ]
        return value

    monkeypatch.setattr(fixtures, "gaad_page", page)
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    for account in ACCOUNTS:
        rows, _ = collect("gaad", account, REGIONS[0], failures=failures)
        assert len(rows) == 1
        data = json.loads(encoded(rows)[0])
        if field == "Policies" and account == ACCOUNTS[0]:
            assert [p["PolicyName"] for p in data[field]] == ["before", "after"]
            continue
        assert len(data[field]) == 3, "A bad inline policy must not erase its principal"
        if account == ACCOUNTS[0]:
            children = data[field][1][
                "PolicyVersionList"
                if field == "Policies"
                else {
                    "UserDetailList": "UserPolicyList",
                    "GroupDetailList": "GroupPolicyList",
                    "RoleDetailList": "RolePolicyList",
                }[field]
            ]
            assert [
                c["VersionId" if field == "Policies" else "PolicyName"]
                for c in children
            ] == ["before", "after"]
    assert sum(failures.calls.values()) == 1
    key = next(iter(failures.calls))
    assert key[2:4] == (ACCOUNTS[0], "global")
    assert "broken" in key[4]
    assert "synthetic-secret" not in caplog.text


def test_every_collection_site_uses_the_shared_mechanism():
    """New registrations, reads and iteration sites cannot silently evade fixtures."""
    import sys
    from pathlib import Path

    source_root = Path(resources.__file__).parent
    paths = {str(p) for p in source_root.glob("*.py")}
    visited = set()

    def local(frame, event, arg):
        if event == "line":
            visited.add((frame.f_code.co_filename, frame.f_lineno))
        return local

    def trace(frame, event, arg):
        if frame.f_code.co_filename in paths:
            return local
        return None

    previous = sys.gettrace()
    try:
        sys.settrace(trace)
        for name in REGISTRY:
            rows, _ = collect(name, *SCOPES[0], failures=CollectionFailures())
            assert rows, name
    finally:
        sys.settrace(previous)
    missing = []
    for path in sorted(source_root.glob("*.py")):
        if path.name in {"__init__.py", "common.py"}:
            continue
        tree = ast.parse(path.read_text())
        for function in tree.body:
            if (
                not isinstance(function, ast.FunctionDef)
                or function.name == "all_resources"
            ):
                continue
            for node in ast.walk(function):
                assert not isinstance(node, ast.ExceptHandler), (
                    f"{path.name}:{node.lineno}: service-specific exception handler"
                )
                if (
                    isinstance(node, ast.For)
                    and not isinstance(node.iter, (ast.Tuple, ast.List))
                    and function.name != "_policy_document"
                ):
                    assert (
                        isinstance(node.iter, ast.Call)
                        and isinstance(node.iter.func, ast.Name)
                        and node.iter.func.id == "collection_iter"
                    ), f"{path.name}:{node.lineno}: unguarded iteration"
                if isinstance(node, ast.For) and function.name == "_policy_document":
                    assert (str(path), node.lineno) in visited, (
                        "The bounded policy-version loop needs a fixture"
                    )
                if not isinstance(node, ast.Call):
                    continue
                call = node.func
                guarded = (
                    isinstance(call, ast.Name)
                    and call.id
                    in {
                        "collection_client",
                        "collection_iter",
                        "collection_unit",
                        "validate_collection_model",
                    }
                ) or (
                    isinstance(call, ast.Attribute)
                    and call.attr in {"capture", "read", "get_paginator", "paginate"}
                )
                if guarded and (str(path), node.lineno) not in visited:
                    missing.append(
                        f"{path.name}:{node.lineno}:{function.name}:{ast.unparse(call)}"
                    )
    assert not missing, "Collection sites without an executing fixture: " + ", ".join(
        missing
    )


@pytest.mark.parametrize("name", ["inline_policies", "policy_attachments"])
def test_nested_items_keep_each_owning_principal(name, monkeypatch, caplog):
    import collection_registry_fixtures as fixtures

    original = fixtures.fixture

    class BadChild:
        def __getattr__(self, attribute):
            if attribute == "policy_name" and name == "inline_policies":
                return "same"
            if attribute == "policy_arn" and name == "policy_attachments":
                return f"arn:aws:iam::{ACCOUNTS[0]}:policy/same"
            if attribute not in {"policy_document", "policy_name"}:
                raise AttributeError(attribute)
            raise RuntimeError("synthetic-secret-nested-child")

    def make(*args, **kwargs):
        upstream, options, events = original(*args, **kwargs)
        if args[0] == name and args[1] == ACCOUNTS[0]:
            for user in upstream.user_detail_list[:2]:
                field = (
                    "user_policy_list"
                    if name == "inline_policies"
                    else "attached_managed_policies"
                )
                good = getattr(user, field)[0]
                setattr(user, field, [good, BadChild(), good])
        return upstream, options, events

    monkeypatch.setitem(collect.__globals__, "fixture", make)
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    rows, _ = collect(name, *SCOPES[0], failures=failures)
    assert (
        len(rows) == 11
    )  # All healthy inline/attached policies, all three principal types.
    assert sum(failures.calls.values()) == 2
    assert len(failures.calls) == 2, (
        "The same child identity in different parents must not merge"
    )
    assert {key[4].split(" -> ", 1)[0] for key in failures.calls} == {
        f"arn:aws:iam::{ACCOUNTS[0]}:user/before",
        f"arn:aws:iam::{ACCOUNTS[0]}:user/broken",
    }
    assert all(key[4].endswith("same") for key in failures.calls)
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_registered_deferred_boundary_contract(name, monkeypatch, caplog):
    """Inject at the AWS-owned scheduling and deferred-call interfaces too."""
    from functools import partial, wraps

    module = import_module(inspect.unwrap(REGISTRY[name].__wrapped__).__module__)
    original = getattr(module, "safe_defer", None)
    if original is None:
        return  # No deferred site in this module; SDK/model phases still execute.
    observed = []

    def observe(func=None, **options):
        if func is None:
            return partial(observe, **options)
        schedule = original(func, **options)

        @wraps(schedule)
        def call(*args, **kwargs):
            observed.append(func.__name__)
            return schedule(*args, **kwargs)

        return call

    caplog.set_level(logging.INFO)
    with monkeypatch.context() as patch:
        patch.setattr(module, "safe_defer", observe)
        baseline, _ = collect(name, *SCOPES[0], failures=CollectionFailures())
    for selected in dict.fromkeys(observed):
        target = 2 if observed.count(selected) >= 3 else 1
        for phase in ("schedule", "execute"):
            count = 0
            injected = False

            def instrument(
                func=None, selected=selected, target=target, phase=phase, **options
            ):
                if func is None:
                    return partial(instrument, **options)

                def fail_once():
                    nonlocal count, injected
                    if func.__name__ == selected:
                        count += 1
                        if count == target:
                            injected = True
                            raise RuntimeError("synthetic-secret-deferred")

                @wraps(func)
                def execute(*args, **kwargs):
                    if phase == "execute":
                        fail_once()
                    return func(*args, **kwargs)

                scheduled = original(execute, **options)

                @wraps(scheduled)
                def schedule(*args, **kwargs):
                    if phase == "schedule":
                        fail_once()
                    return scheduled(*args, **kwargs)

                return schedule

            failures = CollectionFailures()
            with monkeypatch.context() as patch:
                patch.setattr(module, "safe_defer", instrument)
                for unit in SCOPES:
                    rows, _ = collect(name, *unit, failures=failures)
                    if unit == SCOPES[0]:
                        expected = encoded(baseline)
                        expected.pop(target - 1)
                    else:
                        # Healthy controls use the same real registration.
                        with monkeypatch.context() as control:
                            control.setattr(module, "safe_defer", original)
                            expected_rows, _ = collect(
                                name, *unit, failures=CollectionFailures()
                            )
                        expected = encoded(expected_rows)
                    assert encoded(rows) == expected, (name, selected, phase, unit)
            assert injected, (name, selected, phase)
            assert sum(failures.calls.values()) == 1, (
                name,
                selected,
                phase,
                failures.calls,
            )
            key = next(iter(failures.calls))
            assert key[2] == ACCOUNTS[0] and key[3] in {REGIONS[0], "global"}
            assert key[4].endswith(LABELS[target - 1]), (name, selected, phase, key)
            assert "synthetic-secret" not in caplog.text
            assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize(
    "name",
    sorted(
        {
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
    ),
)
def test_structured_inventory_scalar_is_never_a_diagnostic_identity(name, caplog):
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    baseline, _ = collect(name, *SCOPES[0], failures=CollectionFailures())
    rows, events = collect(name, *SCOPES[0], failures=failures, item_fault="scalar")
    assert any(op == "item-fault" for op, _ in events)
    assert rows and len(rows) >= len(baseline) - 1
    assert sum(failures.calls.values()) == 1
    assert "synthetic-secret" not in caplog.text
    assert "synthetic-secret" not in str(failures.calls)
    assert all(r.exc_info is None for r in caplog.records)


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_registered_cleanup_discovery_contract(name, caplog):
    """Discovery and invocation of cleanup have the same isolation contract."""
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    baseline, traces = {}, {}
    for unit in SCOPES:
        baseline[unit], traces[unit] = collect(
            name, *unit, failures=CollectionFailures()
        )
    client_count = sum(op == "client" for op, _ in traces[SCOPES[0]])
    # Pure local registrations are executing controls, with no invented clients.
    target = 3 if client_count >= 4 else 1
    discovered = 0
    injected = False
    identity = None

    def fail_lookup(resource):
        nonlocal discovered, injected, identity
        discovered += 1
        if discovered == target:
            injected = True
            identity = resource
            raise RuntimeError("synthetic-secret-cleanup-lookup")

    for unit in SCOPES:
        rows, events = collect(
            name,
            *unit,
            failures=failures,
            cleanup_lookup_fault=fail_lookup if unit == SCOPES[0] else None,
        )
        assert encoded(rows) == encoded(baseline[unit]), (name, unit)
        # Cleanup discovery cannot remove any independent provider read.
        assert [e for e in events if e[0] != "close"] == [
            e for e in traces[unit] if e[0] != "close"
        ]
        assert sum(op == "close" for op, _ in events) == sum(
            op == "close" for op, _ in traces[unit]
        ) - int(unit == SCOPES[0] and bool(client_count))
    assert injected == bool(client_count), name
    assert sum(failures.calls.values()) == int(bool(client_count)), (
        name,
        failures.calls,
    )
    if injected:
        key = next(iter(failures.calls))
        assert key[0].endswith(":CloseClient"), (name, key)
        assert key[1:3] == ("RuntimeError", ACCOUNTS[0])
        assert key[3] in {REGIONS[0], "global"}
        if identity:
            assert key[4].endswith(identity), (name, key, identity)
        assert failures.accounts == {ACCOUNTS[0]}
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


class FailedResponse(dict):
    """An API succeeded but processing its response fails before assignment."""

    def __getitem__(self, key):
        raise RuntimeError("synthetic-secret-response-projection")

    def get(self, *args):
        raise RuntimeError("synthetic-secret-response-projection")

    def keys(self):
        raise RuntimeError("synthetic-secret-response-projection")

    def __iter__(self):
        raise RuntimeError("synthetic-secret-response-projection")

    def pop(self, *args):
        raise RuntimeError("synthetic-secret-response-projection")


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_registered_read_response_processing_contract(name, caplog):
    """Every observed independent read includes response processing in its scope.

    Inventory prerequisites cannot promise a resource that has not been discovered;
    their item/page contracts run above. Every other observed response participates
    automatically, including a new read added to an existing registration.
    """
    inventory = {
        "describe_regions",
        "describe_organization",
        "list_access_entries",
        "list_pod_identity_associations",
        "list_buckets",
        "list_saml_providers",
        "list_open_id_connect_providers",
        "list_views",
        # This response is passed intact to model validation, with no projection.
        # API and nested-model failure phases exercise it in the same registry.
        "get_function_url_config",
    }
    caplog.set_level(logging.INFO)
    baseline, traces = {}, {}
    for unit in SCOPES:
        baseline[unit], traces[unit] = collect(
            name, *unit, failures=CollectionFailures()
        )
    observed = []

    def observe(operation, arguments, response):
        if operation not in inventory:
            assert isinstance(response, dict), (name, operation)
            observed.append(operation)
        return response

    collect(name, *SCOPES[0], failures=CollectionFailures(), response_fault=observe)
    for operation in dict.fromkeys(observed):
        failures = CollectionFailures()
        target = 2 if observed.count(operation) >= 3 else 1
        reached = 0
        injected = False

        def corrupt(op, arguments, response, operation=operation, target=target):
            nonlocal reached, injected
            if op == operation:
                reached += 1
                if reached == target:
                    injected = True
                    return FailedResponse(response)
            return response

        for unit in SCOPES:
            rows, events = collect(
                name,
                *unit,
                failures=failures,
                response_fault=corrupt if unit == SCOPES[0] else None,
            )
            if unit != SCOPES[0]:
                assert encoded(rows) == encoded(baseline[unit]), (name, operation, unit)
                continue
            # Reading location can change the region on the next client; every
            # independent API call must still run with the same resource arguments.
            assert [e for e in events if e[0] != "client"] == [
                e for e in traces[unit] if e[0] != "client"
            ], (name, operation)
            assert len(rows) >= len(baseline[unit]) - 1, (name, operation)
            supported = [row for row in rows if hasattr(row, "collection_partial")]
            if supported and len(rows) == len(baseline[unit]):
                assert sum(row.collection_partial for row in supported) == 1, (
                    name,
                    operation,
                    "Only the affected resource is partial",
                )
            if target == 2:
                assert encoded(rows[:1]) == encoded(baseline[unit][:1])
                assert encoded(rows[-1:]) == encoded(baseline[unit][-1:])
        assert injected, (name, operation)
        assert sum(failures.calls.values()) == 1, (name, operation, failures.calls)
        key = next(iter(failures.calls))
        expected = {
            "get_saml_provider": "GetSAMLProvider",
            "get_open_id_connect_provider": "GetOpenIDConnectProvider",
        }.get(operation) or "".join(p[:1].upper() + p[1:] for p in operation.split("_"))
        assert key[0].rsplit(":", 1)[-1] == expected, (name, operation, key)
        assert key[1:3] == ("RuntimeError", ACCOUNTS[0])
        assert key[3] in {REGIONS[0], "global"}
        assert failures.accounts == {ACCOUNTS[0]}
        if target == 2:
            # Before DescribeCluster succeeds only its discovered name is known.
            expected_identity = (
                LABELS[target - 1]
                if name == "eks"
                else expected_model_identity(name, *SCOPES[0], target - 1)
            )
            assert key[4].endswith(expected_identity), (
                name,
                operation,
                key,
                expected_identity,
            )
        assert "synthetic-secret" not in caplog.text
        assert all(record.exc_info is None for record in caplog.records)
