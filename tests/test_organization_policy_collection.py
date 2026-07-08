import os
from typing import Any


os.environ.setdefault("RUNTIME__LOG_PATH", "/tmp/openhound-test-logs")

from openhound_aws import source
from openhound_aws.source import SourceContext


MANAGEMENT_ACCOUNT_ID = "111111111111"
MEMBER_ACCOUNT_ID = "222222222222"
OTHER_ACCOUNT_ID = "333333333333"


class FakePaginator:
    def __init__(self, operation: str, client: "FakeOrganizationsClient") -> None:
        self.operation = operation
        self.client = client

    def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.client.calls.append((self.operation, kwargs))
        if self.operation == "list_policies":
            assert kwargs == {"Filter": "RESOURCE_CONTROL_POLICY"}
            return [
                {
                    "Policies": [
                        {
                            "Id": "p-rcp",
                            "Arn": (
                                f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
                                "policy/o-test/resource_control_policy/p-rcp"
                            ),
                            "Name": "DenyExternalS3",
                            "Description": "summary description",
                            "Type": "RESOURCE_CONTROL_POLICY",
                            "AwsManaged": False,
                        }
                    ]
                }
            ]
        if self.operation == "list_targets_for_policy":
            assert kwargs == {"PolicyId": "p-rcp"}
            return [
                {
                    "Targets": [
                        {
                            "TargetId": "ou-eng",
                            "Arn": (
                                f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
                                "ou/o-test/ou-eng"
                            ),
                            "Name": "eng",
                            "Type": "ORGANIZATIONAL_UNIT",
                        }
                    ]
                }
            ]
        if self.operation == "list_organizational_units_for_parent":
            parent_id = kwargs["ParentId"]
            return [
                {
                    "OrganizationalUnits": [
                        {
                            "Id": "ou-eng",
                            "Arn": (
                                f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
                                "ou/o-test/ou-eng"
                            ),
                            "Name": "Engineering",
                        }
                    ]
                }
            ] if parent_id == "r-root" else [{"OrganizationalUnits": []}]
        if self.operation == "list_accounts_for_parent":
            parent_id = kwargs["ParentId"]
            accounts = {
                "r-root": [{"Id": OTHER_ACCOUNT_ID}],
                "ou-eng": [{"Id": MEMBER_ACCOUNT_ID}],
            }.get(parent_id, [])
            return [{"Accounts": accounts}]
        raise AssertionError(f"unexpected paginator operation: {self.operation}")


class FakeOrganizationsClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get_paginator(self, operation: str) -> FakePaginator:
        return FakePaginator(operation, self)

    def list_roots(self) -> dict[str, Any]:
        return {"Roots": [{"Id": "r-root"}]}

    def describe_policy(self, PolicyId: str) -> dict[str, Any]:
        assert PolicyId == "p-rcp"
        return {
            "Policy": {
                "PolicySummary": {
                    "Id": "p-rcp",
                    "Arn": (
                        f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
                        "policy/o-test/resource_control_policy/p-rcp"
                    ),
                    "Name": "DenyExternalS3",
                    "Description": "full description",
                    "Type": "RESOURCE_CONTROL_POLICY",
                    "AwsManaged": False,
                },
                "Content": '{"Version":"2012-10-17","Statement":[]}',
            }
        }


class FakeSession:
    def __init__(self, client: FakeOrganizationsClient) -> None:
        self._client = client

    def client(
        self, service_name: str, endpoint_url: str | None = None
    ) -> FakeOrganizationsClient:
        assert service_name == "organizations"
        assert endpoint_url is None
        return self._client


def test_resource_control_policy_resource_flattens_ou_targets(monkeypatch) -> None:
    client = FakeOrganizationsClient()
    ctx = SourceContext(
        account_id=MANAGEMENT_ACCOUNT_ID,
        endpoint_url=None,
        region_name=None,
        session=FakeSession(client),
    )
    monkeypatch.setattr(source.dlt, "defer", lambda fn: fn)

    records = list(source.resource_control_policies(ctx))

    assert len(records) == 1
    policy = records[0]
    assert policy.account_id == MANAGEMENT_ACCOUNT_ID
    assert policy.policy_id == "p-rcp"
    assert policy.arn == (
        f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
        "policy/o-test/resource_control_policy/p-rcp"
    )
    assert policy.policy_name == "DenyExternalS3"
    assert policy.description == "full description"
    assert policy.policy_type == "RESOURCE_CONTROL_POLICY"
    assert policy.aws_managed is False
    assert policy.content == '{"Version":"2012-10-17","Statement":[]}'
    assert policy.account_ids == [MEMBER_ACCOUNT_ID]
    assert len(policy.targets) == 1
    assert policy.targets[0].target_id == "ou-eng"
    assert policy.targets[0].target_type == "ORGANIZATIONAL_UNIT"


def test_resource_control_policy_resource_defers_per_policy_enrichment(
    monkeypatch,
) -> None:
    deferred_calls: list[str] = []

    def fake_defer(fn):
        def wrapper(*args, **kwargs):
            deferred_calls.append(fn.__name__)
            return fn(*args, **kwargs)

        return wrapper

    client = FakeOrganizationsClient()
    ctx = SourceContext(
        account_id=MANAGEMENT_ACCOUNT_ID,
        endpoint_url=None,
        region_name=None,
        session=FakeSession(client),
    )
    monkeypatch.setattr(source.dlt, "defer", fake_defer)

    records = list(source.resource_control_policies(ctx))

    assert len(records) == 1
    assert records[0].policy_id == "p-rcp"
    assert deferred_calls == ["_collect_policy"]
