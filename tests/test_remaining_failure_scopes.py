"""Focused OHAWS-72 review probes; copy unchanged into tests/.

Run: uv run --no-sync pytest -q tests/test_remaining_failure_scopes.py --tb=short
Budget: two accounts, two regions, four EKS children or two SSM items per unit;
two S3 buckets per account.
Synthetic inputs only; no network, threads, sleeps, or framework replacements.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest
from botocore.exceptions import ClientError

from openhound_aws.auth import BucketPolicyConfiguration
from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import Account, AWSRegion, EKSCluster
from openhound_aws.resources.eks import (
    eks_cluster_access_entries,
    eks_node_groups,
    eks_pod_identity_associations,
)
from openhound_aws.resources.s3 import s3_buckets
from openhound_aws.resources.ssm import ssm_parameters

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("inject_fault", [False, True])
def test_bucket_client_cleanup_retains_its_bound_scope(inject_fault, caplog):
    auth = Auth()
    closed = set()
    expected = set()
    for account in ACCOUNTS:

        class S3:
            def __init__(self, region, account=account):
                self.region = region
                self.account = account

            def list_buckets(self):
                return {
                    "Buckets": [
                        {"Name": f"review-{self.account}-{index}"} for index in range(2)
                    ]
                }

            def get_bucket_location(self, Bucket):
                return {"LocationConstraint": REGIONS[int(Bucket[-1])]}

            def get_bucket_tagging(self, **kwargs):
                return {"TagSet": []}

            def __getattr__(self, name):
                assert name in {
                    "get_bucket_policy",
                    "get_bucket_acl",
                    "get_bucket_policy_status",
                    "get_public_access_block",
                    "get_bucket_ownership_controls",
                }
                return lambda **kwargs: {}

            def close(self):
                closed.add((self.account, self.region))
                if inject_fault and self.account == ACCOUNTS[0] and self.region:
                    raise RuntimeError("synthetic-secret")

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(
                region_name=REGIONS[0],
                client=lambda service, region_name=None, cls=S3, **kw: cls(region_name),
            ),
        )
        expected.update(
            (account, region, f"arn:aws:s3:::review-{account}-{index}")
            for index, region in enumerate(REGIONS)
            if inject_fault and account == ACCOUNTS[0]
        )
    policy = BucketPolicyConfiguration.from_init_value({"include": True})
    accounts = dlt.resource(
        [Account(AccountId=account) for account in ACCOUNTS], name="cleanup_accounts"
    )
    with caplog.at_level(logging.INFO):
        rows = list(accounts | s3_buckets(auth, policy))
        auth.failures.log_summary()
    assert len(rows) == 4
    assert closed == {(a, r) for a in ACCOUNTS for r in (*REGIONS, None)}
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    assert all(
        key[:2] == ("s3:CloseClient", "RuntimeError") for key in auth.failures.calls
    )
    assert {(key[2], key[3], key[4]) for key in auth.failures.calls} == expected, (
        auth.failures.calls
    )


@pytest.mark.parametrize("kind", ["access", "nodegroup", "pod"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_eks_child_validation_retains_each_known_identity(kind, inject_fault, caplog):
    auth = Auth()
    expected_failures = set()
    expected_rows = set()
    for account in ACCOUNTS:

        def client(service, region_name=None, account=account, **kwargs):
            records = {}
            cluster_arn = f"arn:aws:eks:{region_name}:{account}:cluster/review"
            for name in ("before", "bad-one", "bad-two", "after"):
                bad = (
                    inject_fault
                    and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                    and name.startswith("bad-")
                )
                identity = (
                    f"arn:aws:iam::{account}:role/{name}"
                    if kind == "access"
                    else f"arn:aws:eks:{region_name}:{account}:"
                    + (
                        f"nodegroup/review/{name}/native"
                        if kind == "nodegroup"
                        else f"podidentityassociation/review/{name}"
                    )
                )
                if kind == "access":
                    record = {"principalArn": identity, "username": name}
                    bad_field = "username"
                elif kind == "nodegroup":
                    record = {
                        "nodegroupName": name,
                        "nodegroupArn": identity,
                        "status": "ACTIVE",
                    }
                    bad_field = "status"
                else:
                    record = {
                        "associationId": name,
                        "associationArn": identity,
                        "namespace": "app",
                    }
                    bad_field = "namespace"
                if bad:
                    record[bad_field] = {"secret": "synthetic-secret"}
                records[identity if kind == "access" else name] = record
                (expected_failures if bad else expected_rows).add(
                    (
                        account,
                        region_name,
                        f"{cluster_arn} -> {identity}" if bad else identity,
                    )
                )
            return SimpleNamespace(
                list_access_entries=lambda **kw: {"accessEntries": list(records)},
                describe_access_entry=lambda principalArn, **kw: {
                    "accessEntry": records[principalArn]
                },
                list_associated_access_policies=lambda **kw: {
                    "associatedAccessPolicies": []
                },
                get_paginator=lambda name: SimpleNamespace(
                    paginate=lambda **kw: [{"nodegroups": list(records)}]
                ),
                describe_nodegroup=lambda nodegroupName, **kw: {
                    "nodegroup": records[nodegroupName]
                },
                list_pod_identity_associations=lambda **kw: {
                    "associations": list(records.values())
                },
                describe_pod_identity_association=lambda associationId, **kw: {
                    "association": records[associationId]
                },
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(region_name=REGIONS[0], client=client),
        )
    clusters = dlt.resource(
        [
            EKSCluster(
                name="review",
                arn=f"arn:aws:eks:{r}:{a}:cluster/review",
                accountId=a,
                region=r,
            )
            for a in ACCOUNTS
            for r in REGIONS
        ],
        name=f"child_identity_{kind}",
    )
    transformer = {
        "access": eks_cluster_access_entries,
        "nodegroup": eks_node_groups,
        "pod": eks_pod_identity_associations,
    }[kind]
    with caplog.at_level(logging.INFO):
        rows = list(clusters | transformer(auth))
        auth.failures.log_summary()
    actual_rows = {
        (
            row.account_id,
            row.region,
            getattr(
                row,
                {
                    "access": "principal_arn",
                    "nodegroup": "nodegroup_arn",
                    "pod": "association_arn",
                }[kind],
            ),
        )
        for row in rows
    }
    assert actual_rows == expected_rows
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    assert {
        (key[2], key[3], key[4]) for key in auth.failures.calls
    } == expected_failures, auth.failures.calls


@pytest.mark.parametrize("operation_name", [None, "", "ListTagsForResource"])
def test_api_error_without_operation_name_keeps_items_and_context(
    operation_name, caplog
):
    auth = Auth()
    for account in ACCOUNTS:

        def client(service, region_name=None, account=account, **kwargs):
            def tags(ResourceId, **kw):
                if (account, region_name, ResourceId) == (
                    ACCOUNTS[0],
                    REGIONS[0],
                    "before",
                ):
                    raise ClientError(
                        {
                            "Error": {
                                "Code": "InternalError",
                                "Message": "synthetic-secret",
                            }
                        },
                        operation_name,
                    )
                return {"TagList": []}

            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(
                    paginate=lambda: [
                        {
                            "Parameters": [
                                {"Name": n, "Type": "String"}
                                for n in ("before", "after")
                            ]
                        }
                    ]
                ),
                list_tags_for_resource=tags,
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
    regions = dlt.resource(
        [AWSRegion(AccountId=a, RegionName=r) for a in ACCOUNTS for r in REGIONS],
        name="missing_operation_regions",
    )
    with caplog.at_level(logging.INFO):
        rows = list(regions | ssm_parameters(auth))
        auth.failures.log_summary()
    assert len(rows) == 8
    partial = [row for row in rows if row.collection_partial]
    assert len(partial) == 1 and partial[0].unknown_attributes == ["tags"]
    key, count = next(iter(auth.failures.calls.items()))
    assert key == (
        "ssm:ListTagsForResource",
        "InternalError",
        ACCOUNTS[0],
        REGIONS[0],
        f"arn:aws:ssm:{REGIONS[0]}:{ACCOUNTS[0]}:parameter/before",
    )
    assert count == 1 and len(auth.failures.calls) == 1
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
