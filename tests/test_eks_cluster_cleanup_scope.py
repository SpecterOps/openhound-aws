"""Offline probe for root EKS cluster cleanup failure contexts.

Adopt unchanged in tests/ and run:
uv run --no-sync pytest -q tests/test_eks_cluster_cleanup_scope.py --tb=short
Budget: two accounts x four clusters, repeated in each of two default regions;
two failed cluster-client closes in the first account. No network or sleeps.
"""

import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import Account
from openhound_aws.resources.eks import eks

ACCOUNTS = ("111111111111", "222222222222")
NAMES = ("before", "bad-one", "bad-two", "after")


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("region", ["us-east-1", "eu-west-1"])
@pytest.mark.parametrize("inject_fault", [False, True])
def test_root_eks_cluster_cleanup_retains_known_cluster(region, inject_fault, caplog):
    auth = Auth()
    closed = []
    reached = []
    for account in ACCOUNTS:
        counter = [0]

        def client(service, account=account, counter=counter, **kwargs):
            assert service == "eks"
            index = counter[0]
            counter[0] += 1
            # One discovery client, then one distinct client per deferred cluster.
            name = None if index == 0 else NAMES[index - 1]

            def describe_cluster(name):
                reached.append((account, name))
                return {
                    "cluster": {
                        "name": name,
                        "arn": f"arn:aws:eks:{region}:{account}:cluster/{name}",
                    }
                }

            def close():
                closed.append((account, name))
                if inject_fault and account == ACCOUNTS[0] and name in NAMES[1:3]:
                    raise RuntimeError("synthetic-secret-close-failure")

            return SimpleNamespace(
                close=close,
                describe_cluster=describe_cluster,
                get_paginator=lambda op: SimpleNamespace(
                    paginate=lambda: [{"clusters": list(NAMES)}]
                ),
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(region_name=region, client=client),
        )

    accounts = dlt.resource(
        [Account(AccountId=account) for account in ACCOUNTS],
        name="root_eks_cleanup_accounts",
    )
    with caplog.at_level(logging.INFO):
        rows = list(accounts | eks(auth))
        auth.failures.log_summary()
    expected = {(a, name) for a in ACCOUNTS for name in NAMES}
    assert {(row.account_id, row.name) for row in rows} == expected
    assert set(reached) == expected
    assert set(closed) == {(a, name) for a in ACCOUNTS for name in (None, *NAMES)}
    assert sum(auth.failures.calls.values()) == 2 * int(inject_fault)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    assert all(
        key[:4] == ("eks:CloseClient", "RuntimeError", ACCOUNTS[0], region)
        for key in auth.failures.calls
    )
    # Assert identity content without prescribing name versus ARN representation.
    # Each close belongs to a client created for an explicitly known cluster.
    assert {key[4].rsplit("/", 1)[-1] for key in auth.failures.calls} == (
        set(NAMES[1:3]) if inject_fault else set()
    ), auth.failures.calls
    assert all(count == 1 for count in auth.failures.calls.values())
