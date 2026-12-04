"""Offline OHAWS-72 review probes; copy unchanged into tests/.

Run: uv run --no-sync pytest -q tests/test_nested_context_and_partial_pages.py --tb=short
Budget: two accounts, two regions, two keys or four inventory rows per unit;
two policies per management account for each policy type. No threads, network,
sleeps, scheduler stubs or production edits.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion
from openhound_aws.resources.cloudformation import cloudformation_stacks
from openhound_aws.resources.kms import kms_keys
from openhound_aws.resources.ssm import ssm_parameters

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


def seeds(name):
    return dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a in ACCOUNTS for r in REGIONS],
        name=name,
    )


@pytest.mark.parametrize("service", ["ssm", "cloudformation"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_nested_inventory_model_failures_retain_distinct_identities(
    service, inject_fault, caplog
):
    auth = Auth()
    expected_rows = set()
    expected_failures = set()
    for account in ACCOUNTS:

        def client(service_name, account=account, region_name=None, **kwargs):
            records = []
            for name in ("before", "bad-one", "bad-two", "after"):
                bad = (
                    inject_fault
                    and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                    and name.startswith("bad-")
                )
                if service == "ssm":
                    arn = f"arn:aws:ssm:{region_name}:{account}:parameter/{name}"
                    record = {"Name": name, "ARN": arn, "Type": "String"}
                    if bad:
                        record["Version"] = "synthetic-secret-invalid-number"
                else:
                    arn = f"arn:aws:cloudformation:{region_name}:{account}:stack/{name}/fixture"
                    record = {"StackId": arn, "StackName": name}
                    if bad:
                        record["CreationTime"] = "synthetic-secret-invalid-date"
                (expected_failures if bad else expected_rows).add(arn)
                records.append(record)
            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(
                    paginate=lambda: [
                        {"Parameters" if service == "ssm" else "Stacks": records}
                    ]
                ),
                list_tags_for_resource=lambda **kwargs: {"TagList": []},
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    transformer = ssm_parameters if service == "ssm" else cloudformation_stacks
    with caplog.at_level(logging.INFO):
        rows = list(seeds(f"nested_context_{service}") | transformer(auth))
        auth.failures.log_summary()
    assert {row.arn for row in rows} == expected_rows
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    actual = {key[4] for key in auth.failures.calls}
    assert actual == expected_failures, (
        f"Known nested identities lost or merged: {auth.failures.calls}"
    )


@pytest.mark.parametrize("attribute", ["grants", "tags", "aliases"])
@pytest.mark.parametrize("phase", ["next_page", "page_transform"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_kms_optional_pagination_preserves_prior_data_and_unknown_status(
    attribute, phase, inject_fault, caplog
):
    auth = Auth()
    failed_arn = f"arn:aws:kms:{REGIONS[0]}:{ACCOUNTS[0]}:key/before"
    reached_rotation = []
    operation = {
        "grants": "list_grants",
        "tags": "list_resource_tags",
        "aliases": "list_aliases",
    }[attribute]
    field = {"grants": "Grants", "tags": "Tags", "aliases": "Aliases"}[attribute]
    expected_entry = {
        "grants": {"GrantId": "grant-before"},
        "tags": {"TagKey": "key", "TagValue": "before"},
        "aliases": {"TargetKeyId": "before", "AliasName": "alias/before"},
    }[attribute]
    for account in ACCOUNTS:

        def client(service_name, account=account, region_name=None, **kwargs):
            current_key = None

            def arn(name):
                return f"arn:aws:kms:{region_name}:{account}:key/{name}"

            def describe_key(KeyId):
                nonlocal current_key
                current_key = KeyId
                return {"KeyMetadata": {"KeyId": KeyId, "Arn": arn(KeyId)}}

            def paginator(name):
                def pages(**kwargs):
                    if name == "list_keys":
                        yield {
                            "Keys": [
                                {"KeyId": key, "KeyArn": arn(key)}
                                for key in ("before", "after")
                            ]
                        }
                        return
                    fault = (
                        inject_fault
                        and name == operation
                        and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                        and (attribute == "aliases" or current_key == "before")
                    )
                    if name == operation:
                        yield {field: [dict(expected_entry)]}
                        if fault:
                            if phase == "next_page":
                                raise RuntimeError("synthetic-secret-pagination")
                            yield {field: None}
                        yield {field: []}
                    else:
                        yield {
                            "list_aliases": "Aliases",
                            "list_grants": "Grants",
                            "list_resource_tags": "Tags",
                        }[name] and {}

                return SimpleNamespace(paginate=pages)

            def rotation(KeyId):
                reached_rotation.append((account, region_name, KeyId))
                return {"KeyRotationEnabled": True}

            return SimpleNamespace(
                get_paginator=paginator,
                describe_key=describe_key,
                get_key_policy=lambda **kwargs: {},
                get_key_rotation_status=rotation,
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    with caplog.at_level(logging.INFO):
        rows = list(seeds("optional_pages") | kms_keys(auth))
        auth.failures.log_summary()
    assert len(rows) == 8
    assert len(reached_rotation) == 8
    assert sum(auth.failures.calls.values()) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    key = next(row for row in rows if row.arn == failed_arn)
    actual = getattr(key, attribute)
    if attribute == "tags":
        actual = [tag.model_dump(by_alias=True) for tag in actual]
    violations = []
    if actual != [expected_entry]:
        violations.append(
            f"{attribute}: lost prior successful page {expected_entry}; got {actual}"
        )
    if key.collection_partial != inject_fault:
        violations.append(
            f"{attribute}: incorrect collection_partial={key.collection_partial}"
        )
    if (attribute in (key.unknown_attributes or [])) != inject_fault:
        violations.append(
            f"{attribute}: incorrect unknown_attributes={key.unknown_attributes}"
        )
    assert not violations, "\n".join(violations)


@pytest.mark.parametrize(
    "policy_type", ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"]
)
@pytest.mark.parametrize("phase", ["next_page", "page_transform"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_organization_target_pages_preserve_data_and_unknown_status(
    policy_type, phase, inject_fault, caplog
):
    from openhound_aws.resources.organizations import (
        resource_control_policies,
        service_control_policies,
    )

    all_rows = []
    all_failures = []
    target = {
        "Arn": f"arn:aws:organizations::{ACCOUNTS[0]}:account/o-fixture/{ACCOUNTS[0]}",
        "Name": "Fixture",
        "TargetId": ACCOUNTS[0],
        "Type": "ACCOUNT",
    }
    for account in ACCOUNTS:
        auth = SimpleNamespace(failures=CollectionFailures())

        def paginator(name, account=account):
            def pages(**kwargs):
                if name == "list_policies":
                    yield {
                        "Policies": [
                            {
                                "Id": f"p-{key}",
                                "Name": key,
                                "Type": policy_type,
                                "Arn": f"arn:aws:organizations::{account}:policy/o-fixture/{policy_type.lower()}/p-{key}",
                            }
                            for key in ("before", "after")
                        ]
                    }
                    return
                assert name == "list_targets_for_policy"
                yield {"Targets": [dict(target)]}
                if (
                    inject_fault
                    and account == ACCOUNTS[0]
                    and kwargs["PolicyId"] == "p-before"
                ):
                    if phase == "next_page":
                        raise RuntimeError("synthetic-secret-pagination")
                    yield {"Targets": None}
                yield {"Targets": []}

            return SimpleNamespace(paginate=pages)

        client = SimpleNamespace(
            get_paginator=paginator,
            describe_policy=lambda **kwargs: {
                "Policy": {"Content": '{"Version":"2012-10-17","Statement":[]}'}
            },
        )
        auth.organization_ctx = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(
                client=lambda *args, _client=client, **kwargs: _client
            ),
        )
        resource = (
            service_control_policies
            if policy_type == "SERVICE_CONTROL_POLICY"
            else resource_control_policies
        )
        with caplog.at_level(logging.INFO):
            all_rows.extend(list(resource(auth)))
            auth.failures.log_summary()
        all_failures.extend(auth.failures.calls.values())
    assert len(all_rows) == 4
    assert sum(all_failures) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    policy = next(
        row
        for row in all_rows
        if row.account_id == ACCOUNTS[0] and row.id == "p-before"
    )
    violations = []
    if [entry.model_dump(by_alias=True) for entry in policy.targets] != [target]:
        violations.append(f"Lost already collected policy targets: {policy.targets}")
    if policy.collection_partial != inject_fault:
        violations.append(f"Incorrect collection_partial={policy.collection_partial}")
    if ("targets" in (policy.unknown_attributes or [])) != inject_fault:
        violations.append(f"Incorrect unknown_attributes={policy.unknown_attributes}")
    assert not violations, "\n".join(violations)
