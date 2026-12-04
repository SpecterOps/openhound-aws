"""Additional rows for the OHAWS-72 shared-boundary registry audit.

Copy unchanged to tests/ and run with uv run --no-sync pytest -q
tests/test_uniform_boundary_contract_gaps.py --tb=short.
Budget: two accounts x two regions, three items per fixture (one organization).
Uses the maintained real-registration fixtures and synthetic clients only.
"""

import logging

import pytest
from collection_registry_fixtures import ACCOUNTS, REGIONS
from test_collection_registry import REGISTRY, collect, encoded, model_for

from openhound_aws.collection_errors import CollectionFailures, collection_scope


@pytest.mark.parametrize("name", ["permission_boundaries", "organizations"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_model_failure_uses_fixture_identity_not_production_selector(
    name, inject_fault, monkeypatch, caplog
):
    """Expected identities come from source fixtures, never resource_identifier."""
    model = model_for(REGISTRY[name])
    original = model.model_validate
    expected_failures = set()

    def validate(value, *args, **kwargs):
        scope = collection_scope.get()
        if inject_fault and scope is not None and scope.account == ACCOUNTS[0]:
            if name == "permission_boundaries":
                failed = value["PrincipalName"] in {"before", "broken"}
                identity = value["PrincipalArn"]
            else:
                failed = True
                identity = value["Organization"]["Arn"]
            if failed:
                expected_failures.add(identity)
                raise RuntimeError("synthetic-secret-model")
        return original(value, *args, **kwargs)

    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    with monkeypatch.context() as patch:
        patch.setattr(model, "model_validate", validate)
        for account in ACCOUNTS:
            rows, _ = collect(name, account, REGIONS[0], failures=failures)
            if name == "permission_boundaries":
                assert len(rows) == (
                    2 if inject_fault and account == ACCOUNTS[0] else 6
                )
            else:
                assert len(rows) == (
                    0 if inject_fault and account == ACCOUNTS[0] else 1
                )
    assert sum(failures.calls.values()) == len(expected_failures)
    assert "synthetic-secret" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)
    actual = {key[4] for key in failures.calls}
    assert actual == expected_failures, failures.calls


class BadDetail(dict):
    """A known resource's response raises while its fields are processed."""

    def get(self, *args, **kwargs):
        raise RuntimeError("synthetic-secret-detail")

    def __getitem__(self, key):
        raise RuntimeError("synthetic-secret-detail")


@pytest.mark.parametrize(
    "name,operation,envelope,argument",
    [
        ("kms_keys", "describe_key", "KeyMetadata", "KeyId"),
        ("eks", "describe_cluster", "cluster", "name"),
        ("saml_providers", "get_saml_provider", None, "SAMLProviderArn"),
        (
            "oidc_providers",
            "get_open_id_connect_provider",
            None,
            "OpenIDConnectProviderArn",
        ),
        ("cloudformation_stack_sets", "describe_stack_set", "StackSet", "StackSetName"),
    ],
)
@pytest.mark.parametrize("inject_fault", [False, True])
def test_detail_processing_stays_inside_its_read_boundary(
    name, operation, envelope, argument, inject_fault, monkeypatch, caplog
):
    import test_collection_registry as registry

    original_fixture = registry.fixture
    caplog.set_level(logging.INFO)
    failures = CollectionFailures()
    observed = []
    injected = False

    def fixture(*args, **kwargs):
        upstream, options, events = original_fixture(*args, **kwargs)
        account, region = args[1:3]
        context = options["auth"][account]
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
                        and (account, region) == (ACCOUNTS[0], REGIONS[0])
                        and arguments[argument].endswith("broken")
                    ):
                        injected = True
                        if envelope:
                            response = {
                                **response,
                                envelope: BadDetail(response[envelope]),
                            }
                        else:
                            response = BadDetail(response)
                    return response

                return call

        context.session.client = lambda *a, **kw: Client(original_client(*a, **kw))
        observed.append((account, region, events))
        return upstream, options, events

    baseline = {}
    for account in ACCOUNTS:
        for region in REGIONS:
            baseline[account, region], _ = collect(
                name, account, region, failures=CollectionFailures()
            )
    rows_by_unit = {}
    with monkeypatch.context() as patch:
        patch.setattr(registry, "fixture", fixture)
        for account in ACCOUNTS:
            for region in REGIONS:
                rows_by_unit[account, region], _ = collect(
                    name, account, region, failures=failures
                )

    assert injected == inject_fault
    assert sum(failures.calls.values()) == int(inject_fault), failures.calls
    assert "synthetic-secret" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)
    for unit, rows in rows_by_unit.items():
        if unit != (ACCOUNTS[0], REGIONS[0]) or not inject_fault:
            assert encoded(rows) == encoded(baseline[unit])
    if name == "kms_keys" and inject_fault:
        events = observed[0][2]
        expected_arn = f"arn:aws:kms:{REGIONS[0]}:{ACCOUNTS[0]}:key/broken"
        independent = {
            (op, kw.get("KeyId"))
            for op, kw in events
            if op
            in {
                "get_key_policy",
                "get_key_rotation_status",
                "page:list_grants",
                "page:list_resource_tags",
            }
        }
        assert {
            (op, expected_arn)
            for op in [
                "get_key_policy",
                "get_key_rotation_status",
                "page:list_grants",
                "page:list_resource_tags",
            ]
        } <= independent
    affected = rows_by_unit[ACCOUNTS[0], REGIONS[0]]
    assert len(affected) == len(baseline[ACCOUNTS[0], REGIONS[0]]), (
        "A failed detail read must retain the known inventory identity and healthy reads",
        name,
    )
    if inject_fault:

        def partial(row):
            return (
                row.get("CollectionPartial", False)
                if isinstance(row, dict)
                else row.collection_partial
            )

        assert sum(partial(row) for row in affected) == 1
        assert all(
            key[2] == ACCOUNTS[0] and "broken" in key[4] for key in failures.calls
        )


@pytest.mark.parametrize(
    "name,identity_field,list_field,accessor",
    [
        ("cloudformation_stacks", "StackId", "Tags", lambda row: row.stack.tags),
        (
            "cloudformation_stacks",
            "StackId",
            "Capabilities",
            lambda row: row.stack.capabilities,
        ),
        ("ec2_instances", "InstanceId", "Tags", lambda row: row.instance.tags),
        (
            "ec2_instances",
            "InstanceId",
            "SecurityGroups",
            lambda row: row.instance.security_groups,
        ),
        (
            "ec2_instances",
            "InstanceId",
            "BlockDeviceMappings",
            lambda row: row.instance.block_device_mappings,
        ),
        ("lambda_functions", "FunctionArn", "Layers", lambda row: row.function.layers),
    ],
)
@pytest.mark.parametrize("inject_fault", [False, True])
def test_single_model_envelopes_keep_independent_list_members(
    name, identity_field, list_field, accessor, inject_fault, monkeypatch, caplog
):
    """The non-policy nested lists found across all registered column models."""
    import test_collection_registry as registry

    original_fixture = registry.fixture
    failures = CollectionFailures()
    injected = False
    caplog.set_level(logging.INFO)

    def fixture(*args, **kwargs):
        upstream, options, events = original_fixture(*args, **kwargs)
        account, region = args[1:3]
        context = options["auth"][account]
        original_client = context.session.client

        def alter(value):
            nonlocal injected
            if isinstance(value, list):
                return [alter(v) for v in value]
            if not isinstance(value, dict):
                return value
            result = {k: alter(v) for k, v in value.items()}
            if str(value.get(identity_field, "")).endswith("broken"):
                bad = inject_fault and (account, region) == (ACCOUNTS[0], REGIONS[0])
                if list_field == "Tags":
                    children = [
                        {"Key": label, "Value": "retained"}
                        for label in ("tag-before", "tag-broken", "tag-after")
                    ]
                    if bad:
                        children[1]["Value"] = {"secret": "synthetic-secret-nested"}
                elif list_field == "Capabilities":
                    children = [
                        "CAPABILITY_IAM",
                        "CAPABILITY_NAMED_IAM",
                        "CAPABILITY_AUTO_EXPAND",
                    ]
                    if bad:
                        children[1] = {"secret": "synthetic-secret-nested"}
                else:
                    children = [
                        {"Arn": f"layer/{label}"}
                        for label in ("before", "broken", "after")
                    ]
                    if bad:
                        children[1] = None
                result[list_field] = children
                injected |= bad
            return result

        class Client:
            def __init__(self, wrapped):
                self.wrapped = wrapped

            def __getattr__(self, method):
                target = getattr(self.wrapped, method)
                if method == "get_paginator":

                    def paginator(operation):
                        original = target(operation)

                        class Pages:
                            def paginate(self, **kwargs):
                                for page in original.paginate(**kwargs):
                                    yield alter(page)

                        return Pages()

                    return paginator
                return target

        context.session.client = lambda *a, **kw: Client(original_client(*a, **kw))
        return upstream, options, events

    rows_by_unit = {}
    with monkeypatch.context() as patch:
        patch.setattr(registry, "fixture", fixture)
        for account in ACCOUNTS:
            for region in REGIONS:
                rows, _ = collect(name, account, region, failures=failures)
                rows_by_unit[account, region] = rows
    assert injected == inject_fault
    assert sum(failures.calls.values()) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)
    for unit, rows in rows_by_unit.items():
        if unit != (ACCOUNTS[0], REGIONS[0]) or not inject_fault:
            assert len(rows) == 3 and len(accessor(rows[1])) == 3
    rows = rows_by_unit[ACCOUNTS[0], REGIONS[0]]
    assert len(rows) == 3, "One malformed nested member erased its entire resource"
    assert len(accessor(rows[1])) == (2 if inject_fault else 3)
    if name == "lambda_functions" and inject_fault:
        assert rows[1].collection_partial and rows[1].unknown_attributes
        assert not rows[0].collection_partial and not rows[2].collection_partial


def _composite_lists():
    from typing import get_args, get_origin

    sites = []
    for name, registration in REGISTRY.items():
        model = model_for(registration)
        for field_name, field in model.model_fields.items():
            annotation = field.annotation
            if get_origin(annotation) is not list:
                annotation = next(
                    (a for a in get_args(annotation) if get_origin(a) is list), None
                )
            if annotation is not None and get_args(annotation)[0] is not str:
                sites.append((name, field.alias or field_name))
    return sites


@pytest.mark.parametrize("name,field", _composite_lists())
def test_invalid_composite_member_is_not_a_diagnostic_identifier(name, field, caplog):
    """A scalar where a model/dict is required is raw data, not a resource ID."""
    from copy import deepcopy

    from openhound_aws.collection_errors import CollectionScope, bind_scope
    from openhound_aws.collection_execution import validate_collection_model

    rows, _ = collect(name, ACCOUNTS[0], REGIONS[0], failures=CollectionFailures())
    raw = (
        rows[0].model_dump(by_alias=True, mode="json")
        if hasattr(rows[0], "model_dump")
        else deepcopy(rows[0])
    )
    healthy = raw.get(field) or []
    raw[field] = [*healthy, "synthetic-secret-provider-payload"]
    failures = CollectionFailures()
    with (
        caplog.at_level(logging.INFO),
        bind_scope(
            CollectionScope(
                failures=failures,
                account=ACCOUNTS[0],
                region=REGIONS[0],
                resource="known-parent",
            )
        ),
    ):
        _, retained = validate_collection_model(model_for(REGISTRY[name]), raw)
    assert retained[field] == healthy
    assert sum(failures.calls.values()) == 1
    assert all(r.exc_info is None for r in caplog.records)
    assert "synthetic-secret-provider-payload" not in caplog.text, failures.calls
