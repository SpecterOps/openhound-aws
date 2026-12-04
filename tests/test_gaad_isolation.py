"""Principal validation preserves other GAAD records and their safe context."""

import logging
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import Account
from openhound_aws.resources.iam import gaad

ACCOUNTS = ("111111111111", "222222222222")
DETAILS = (
    ("UserDetailList", "user_detail_list", "User"),
    ("GroupDetailList", "group_detail_list", "Group"),
    ("RoleDetailList", "role_detail_list", "Role"),
    ("Policies", "policies", "Policy"),
)


class Auth(dict):
    def __init__(self):
        super().__init__()
        self.failures = CollectionFailures()


@pytest.mark.parametrize("field,attribute,kind", DETAILS)
@pytest.mark.parametrize("inject_fault", [False, True])
def test_gaad_validation_retains_other_lists_pages_and_accounts(
    caplog, field, attribute, kind, inject_fault
):
    auth = Auth()
    for account in ACCOUNTS:

        def record(record_kind, name, account=account):
            return {
                f"{record_kind}Name": name,
                f"{record_kind}Id": name,
                "Arn": f"arn:aws:iam::{account}:{record_kind.lower()}/{name}",
                "Path": "/",
                "CreateDate": "2026-01-01T00:00:00Z",
                "DefaultVersionId": "v1",
            }

        pages = []
        for name in ("before", "later-page"):
            pages.append(
                {key: [record(record_kind, name)] for key, _, record_kind in DETAILS}
            )
        if inject_fault and account == ACCOUNTS[0]:
            broken = record(kind, "broken")
            broken["CreateDate"] = "synthetic-secret-invalid-date"
            pages[0][field].append(broken)
            pages[0][field].append(record(kind, "after"))

        def client(*args, pages=pages, **kwargs):
            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(paginate=lambda: pages)
            )

        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client),
        )

    seeds = dlt.resource([Account(AccountId=a) for a in ACCOUNTS], name="gaad_lists")
    with caplog.at_level(logging.INFO):
        rows = list(seeds | gaad(auth))
        auth.failures.log_summary()
    for _, attr, record_kind in DETAILS:
        actual = {
            (row.account_id, principal.arn.rsplit("/", 1)[-1])
            for row in rows
            for principal in getattr(row, attr)
        }
        expected = {(a, name) for a in ACCOUNTS for name in ("before", "later-page")}
        if inject_fault and attr == attribute:
            expected.add((ACCOUNTS[0], "after"))
        assert actual == expected
    assert sum(auth.failures.calls.values()) == int(inject_fault)
    if inject_fault:
        assert list(auth.failures.calls) == [
            (
                "iam:TransformItem",
                "ValidationError",
                ACCOUNTS[0],
                "global",
                f"arn:aws:iam::{ACCOUNTS[0]}:{kind.lower()}/broken",
            )
        ]
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
