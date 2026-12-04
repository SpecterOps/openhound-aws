"""Focused OHAWS-72 review probes; synthetic inputs, no network or sleeps.

Copy to tests/test_review_isolation.py and run:
    uv run --no-sync pytest -q tests/test_review_isolation.py --tb=short
Budget: two accounts, two regions for KMS; two GAAD pages/accounts.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import Account, AWSRegion
from openhound_aws.resources.iam import gaad, users
from openhound_aws.resources.kms import kms_keys

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("inject_fault", [False, True])
def test_gaad_bad_principal_preserves_independent_principals(caplog, inject_fault):
    auth = Auth()
    for account in ACCOUNTS:

        def client(*args, account=account, **kwargs):
            def user(name):
                return {
                    "UserName": name,
                    "UserId": "AIDA" + name,
                    "Arn": f"arn:aws:iam::{account}:user/{name}",
                    "Path": "/",
                    "CreateDate": "2026-01-01T00:00:00Z",
                }

            records = [user("before"), user("after")]
            if inject_fault and account == ACCOUNTS[0]:
                broken = user("broken")
                broken["CreateDate"] = "synthetic-invalid-date"
                records.insert(1, broken)
            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(
                    paginate=lambda: [{"UserDetailList": records}]
                )
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    seeds = dlt.resource([Account(AccountId=a) for a in ACCOUNTS], name="gaad_probe")
    with caplog.at_level(logging.INFO):
        rows = list(seeds | gaad(auth) | users(auth))
    actual = {(row.account_id, row.user_name) for row in rows}
    expected = {(a, name) for a in ACCOUNTS for name in ("before", "after")}
    assert actual == expected, f"Healthy sibling principals lost: {expected - actual}"
    assert len(auth.failures.calls) == int(inject_fault)


@pytest.mark.parametrize("inject_fault", [False, True])
def test_kms_grant_setup_failure_preserves_key_and_other_reads(caplog, inject_fault):
    auth = Auth()
    reached_rotation = []
    for account in ACCOUNTS:

        def client(*args, account=account, region_name, **kwargs):
            current_key = None

            def arn(key):
                return f"arn:aws:kms:{region_name}:{account}:key/{key}"

            def describe_key(KeyId):
                nonlocal current_key
                current_key = KeyId
                return {"KeyMetadata": {"KeyId": KeyId, "Arn": arn(KeyId)}}

            def paginator(name):
                if (
                    inject_fault
                    and name == "list_grants"
                    and (account, region_name, current_key)
                    == (ACCOUNTS[0], REGIONS[0], "before")
                ):
                    raise RuntimeError("synthetic-secret")
                page = {
                    "list_aliases": {"Aliases": []},
                    "list_keys": {
                        "Keys": [
                            {"KeyId": k, "KeyArn": arn(k)} for k in ("before", "after")
                        ]
                    },
                    "list_grants": {"Grants": []},
                    "list_resource_tags": {"Tags": []},
                }[name]
                return SimpleNamespace(paginate=lambda **kwargs: [page])

            def rotation(KeyId):
                reached_rotation.append(KeyId)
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
    seeds = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a in ACCOUNTS for r in REGIONS],
        name="kms_probe",
    )
    with caplog.at_level(logging.INFO):
        rows = list(seeds | kms_keys(auth))
    expected = {
        (a, r, k) for a in ACCOUNTS for r in REGIONS for k in ("before", "after")
    }
    actual = {(row.account_id, row.region, row.key_metadata.key_id) for row in rows}
    assert actual == expected, (
        f"Known key lost after one optional-read setup failure: {expected - actual}"
    )
    assert len(reached_rotation) == 8
    partial = [row for row in rows if row.collection_partial]
    assert len(partial) == int(inject_fault)
    if inject_fault:
        assert partial[0].unknown_attributes == ["grants"]
    assert len(auth.failures.calls) == int(inject_fault)
    assert "synthetic-secret" not in caplog.text
