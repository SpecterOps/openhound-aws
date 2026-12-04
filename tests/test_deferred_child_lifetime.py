"""Deferred EKS cleanup retains known child identities through client lifetime.

Run with:
uv run --no-sync pytest -q tests/test_deferred_child_lifetime.py --tb=short
Budget: two accounts x two regions x four children, two failures in one scope.
No network, sleeps, threads or OpenHound replacements.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import EKSCluster
from openhound_aws.resources.eks import (
    eks_cluster_access_entries,
    eks_node_groups,
    eks_pod_identity_associations,
)

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")
NAMES = ("before", "bad-one", "bad-two", "after")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("kind", ["access", "nodegroup", "pod"])
@pytest.mark.parametrize("fault", ["none", "cleanup"])
def test_eks_deferred_child_lifetime_keeps_context(kind, fault, caplog):
    inject_fault = fault != "none"
    auth = Auth()
    clusters = []
    expected_rows = set()
    expected_failures = set()
    reached = set()
    resources = {
        "access": eks_cluster_access_entries,
        "nodegroup": eks_node_groups,
        "pod": eks_pod_identity_associations,
    }
    for account in ACCOUNTS:
        calls = {}

        def client(service, region_name, account=account, calls=calls, **kwargs):
            assert service == "eks"
            calls[region_name] = calls.get(region_name, 0) + 1
            call = calls[region_name]
            reached.add((account, region_name))
            identities = {
                "access": {
                    name: f"arn:aws:iam::{account}:role/{name}" for name in NAMES
                },
                "nodegroup": {name: f"review/{name}" for name in NAMES},
                "pod": {
                    name: f"arn:aws:eks:{region_name}:{account}:podidentityassociation/review/{name}"
                    for name in NAMES
                },
            }[kind]
            if call == 1:
                for name in NAMES:
                    bad = (
                        inject_fault
                        and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                        and name.startswith("bad-")
                    )
                    expected_rows.add((account, region_name, identities[name]))
                    if bad:
                        expected_failures.add((account, region_name, identities[name]))
            bad_client = (
                inject_fault
                and (account, region_name) == (ACCOUNTS[0], REGIONS[0])
                and call in (3, 4)
            )

            def close():
                if bad_client and fault == "cleanup":
                    raise RuntimeError("synthetic-secret-cleanup-failure")

            return SimpleNamespace(
                close=close,
                list_access_entries=lambda **kw: {
                    "accessEntries": list(identities.values())
                },
                describe_access_entry=lambda principalArn, **kw: {
                    "accessEntry": {"principalArn": principalArn}
                },
                list_associated_access_policies=lambda **kw: {
                    "associatedAccessPolicies": []
                },
                get_paginator=lambda op: SimpleNamespace(
                    paginate=lambda **kw: [{"nodegroups": list(NAMES)}]
                ),
                describe_nodegroup=lambda nodegroupName, **kw: {
                    "nodegroup": {"nodegroupName": nodegroupName}
                },
                list_pod_identity_associations=lambda **kw: {
                    "associations": [
                        {"associationId": name, "associationArn": identities[name]}
                        for name in NAMES
                    ]
                },
                describe_pod_identity_association=lambda associationId, **kw: {
                    "association": {
                        "associationId": associationId,
                        "associationArn": identities[associationId],
                    }
                },
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )
        for region in REGIONS:
            clusters.append(
                EKSCluster.model_validate(
                    {
                        "accountId": account,
                        "region": region,
                        "name": "review",
                        "arn": f"arn:aws:eks:{region}:{account}:cluster/review",
                    }
                )
            )
    seeds = dlt.resource(clusters, name="deferred_child_clusters")
    with caplog.at_level(logging.INFO):
        rows = list(seeds | resources[kind](auth))
        auth.failures.log_summary()

    def identity(row):
        return (
            row.principal_arn
            if kind == "access"
            else f"review/{row.nodegroup_name}"
            if kind == "nodegroup"
            else row.association_arn
        )

    assert {
        (row.account_id, row.region, identity(row)) for row in rows
    } == expected_rows
    assert reached == {(a, r) for a in ACCOUNTS for r in REGIONS}
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    assert {
        (key[2], key[3], key[4].split(" -> ")[-1]) for key in auth.failures.calls
    } == expected_failures, auth.failures.calls
