"""OHAWS-72 focused review probes, ready to copy into tests/ unchanged.

Run: uv run --no-sync pytest -q tests/test_remaining_collection_boundaries.py --tb=short
Budget: two accounts, two regions; four nested rows or two KMS keys per unit.
Synthetic inputs only: no network, threads, sleeps or framework replacements.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest
from botocore.exceptions import ClientError

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion
from openhound_aws.resources.cloudformation import cloudformation_stack_sets
from openhound_aws.resources.kms import kms_keys
from openhound_aws.resources.ssm import ssm_managed_instances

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
def test_remaining_nested_identities_survive_validation(service, inject_fault, caplog):
    auth = Auth()
    expected_failures = set()
    expected_rows = set()
    for account in ACCOUNTS:

        def client(service_name, account=account, region_name=None, **kwargs):
            records = []
            for index, name in enumerate(("before", "bad-one", "bad-two", "after")):
                bad = (
                    inject_fault
                    and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                    and name.startswith("bad-")
                )
                if service == "ssm":
                    identity = f"i-{index:08d}"
                    record = {"InstanceId": identity, "PingStatus": "Online"}
                    if bad:
                        record["PingStatus"] = {"secret": "synthetic-secret"}
                else:
                    identity = f"arn:aws:cloudformation:{region_name}:{account}:stackset/{name}/fixture"
                    record = {"StackSetName": name, "StackSetARN": identity}
                    if bad:
                        record["PermissionModel"] = {"secret": "synthetic-secret"}
                (expected_failures if bad else expected_rows).add(
                    (account, region_name, identity)
                )
                records.append(record)
            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(
                    paginate=lambda **kw: [
                        {
                            "InstanceInformationList"
                            if service == "ssm"
                            else "Summaries": records
                        }
                    ]
                ),
                describe_stack_set=lambda StackSetName: {
                    "StackSet": next(
                        r for r in records if r["StackSetName"] == StackSetName
                    )
                },
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    transformer = (
        ssm_managed_instances if service == "ssm" else cloudformation_stack_sets
    )
    with caplog.at_level(logging.INFO):
        rows = list(seeds(f"remaining_nested_{service}") | transformer(auth))
        auth.failures.log_summary()
    actual_rows = {
        (
            row["AccountId"] if service == "ssm" else row.account_id,
            row["Region"] if service == "ssm" else row.region,
            row["InstanceInformation"]["InstanceId"] if service == "ssm" else row.arn,
        )
        for row in rows
    }
    assert actual_rows == expected_rows
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    actual_failures = {(key[2], key[3], key[4]) for key in auth.failures.calls}
    assert actual_failures == expected_failures, auth.failures.calls


@pytest.mark.parametrize("fault", [None, "unexpected", "api"])
def test_kms_metadata_failure_still_runs_independent_reads(fault, caplog):
    auth = Auth()
    reached = set()
    expected = set()
    for account in ACCOUNTS:

        def client(service_name, account=account, region_name=None, **kwargs):
            def arn(key):
                return f"arn:aws:kms:{region_name}:{account}:key/{key}"

            def fail(key):
                return fault and (account, region_name, key) == (
                    ACCOUNTS[0],
                    REGIONS[0],
                    "before",
                )

            def describe_key(KeyId):
                if fail(KeyId):
                    if fault == "api":
                        raise ClientError(
                            {
                                "Error": {
                                    "Code": "InternalError",
                                    "Message": "synthetic-secret",
                                }
                            },
                            "DescribeKey",
                        )
                    raise RuntimeError("synthetic-secret")
                return {"KeyMetadata": {"KeyId": KeyId, "Arn": arn(KeyId)}}

            def paginator(name):
                def pages(**kwargs):
                    if name == "list_keys":
                        yield {
                            "Keys": [
                                {"KeyId": k, "KeyArn": arn(k)}
                                for k in ("before", "after")
                            ]
                        }
                    elif name == "list_aliases":
                        yield {"Aliases": []}
                    else:
                        reached.add((account, region_name, kwargs["KeyId"], name))
                        yield (
                            {"Tags": [{"TagKey": "source", "TagValue": "retained"}]}
                            if name == "list_resource_tags"
                            else {"Grants": [{"GrantId": "retained-grant"}]}
                        )

                return SimpleNamespace(paginate=pages)

            def policy(KeyId, **kwargs):
                reached.add((account, region_name, KeyId, "get_key_policy"))
                return {"Policy": '{"Version":"2012-10-17","Statement":[]}'}

            def rotation(KeyId):
                reached.add((account, region_name, KeyId, "get_key_rotation_status"))
                return {"KeyRotationEnabled": True}

            for key in ("before", "after"):
                for op in (
                    "list_resource_tags",
                    "list_grants",
                    "get_key_policy",
                    "get_key_rotation_status",
                ):
                    expected.add((account, region_name, arn(key), op))
            return SimpleNamespace(
                get_paginator=paginator,
                describe_key=describe_key,
                get_key_policy=policy,
                get_key_rotation_status=rotation,
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    with caplog.at_level(logging.INFO):
        rows = list(seeds("metadata_independent_reads") | kms_keys(auth))
        auth.failures.log_summary()
    assert len(rows) == 8
    assert sum(auth.failures.calls.values()) == int(bool(fault))
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    affected = next(
        row
        for row in rows
        if row.account_id == ACCOUNTS[0]
        and row.region == REGIONS[0]
        and row.key_metadata.key_id == "before"
    )
    violations = []
    if reached != expected:
        violations.append(f"Independent reads skipped: {expected - reached}")
    if (
        affected.key_rotation_status is not True
        or not affected.tags
        or not affected.grants
        or affected.policy is None
    ):
        violations.append(
            "Successful independent attributes were not retained on the known key"
        )
    if bool(affected.collection_partial) != bool(fault):
        violations.append(f"Incorrect partial state: {affected.collection_partial}")
    if set(affected.unknown_attributes or []) != ({"key_metadata"} if fault else set()):
        violations.append(
            f"Incorrect unknown attributes: {affected.unknown_attributes}"
        )
    assert not violations, "\n".join(violations)
