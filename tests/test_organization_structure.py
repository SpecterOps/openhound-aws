import dlt
import pytest
from pydantic import ValidationError

from openhound_aws.auth import SourceContext
from openhound_aws.models.organizations import Organization, OrganizationRelationship
from openhound_aws.resources.organizations import (
    _organization_relationship_rows,
    organization_relationships,
    organizations,
)


MANAGEMENT_ACCOUNT_ID = "123456789012"
ORGANIZATION_ID = "o-example"
ROOT_A_ID = "r-roota"
ROOT_B_ID = "r-rootb"
OU_A_ID = "ou-roota-aaaaaaaa"
OU_B_ID = "ou-roota-bbbbbbbb"
NESTED_OU_ID = "ou-roota-cccccccc"


class FakePaginator:
    def __init__(self, pages, accounts=None):
        self.pages = pages
        self.accounts = accounts or []
        self.calls = []

    def paginate(self, **kwargs):
        self.calls.append(kwargs)
        if not kwargs:
            yield {"Accounts": self.accounts}
            return
        yield from self.pages.get((kwargs["ParentId"], kwargs["ChildType"]), [])


class FakeOrganizationsClient:
    def __init__(self, pages, organization=None, roots=None, accounts=None):
        self.paginator = FakePaginator(pages, accounts)
        self.organization = organization
        self.roots = roots or []

    def describe_organization(self):
        return {"Organization": self.organization}

    def list_roots(self):
        return {"Roots": self.roots}

    def get_paginator(self, operation_name: str):
        assert operation_name in {"list_children", "list_accounts"}
        return self.paginator


class FakeSession:
    def __init__(self, organizations_client):
        self.organizations_client = organizations_client

    def client(self, service_name: str, **kwargs):
        assert service_name == "organizations"
        return self.organizations_client


class FakeAuth:
    def __init__(self, ctx: SourceContext):
        self.organization_ctx = ctx


def _organization() -> Organization:
    return Organization.model_validate(
        {
            "AccountId": MANAGEMENT_ACCOUNT_ID,
            "Organization": {
                "Id": ORGANIZATION_ID,
                "Arn": (
                    f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
                    f"organization/{ORGANIZATION_ID}"
                ),
                "FeatureSet": "ALL",
                "ManagementAccountId": MANAGEMENT_ACCOUNT_ID,
            },
            "Roots": [{"Id": ROOT_A_ID}, {"Id": ROOT_B_ID}],
        }
    )


def _ctx(client: FakeOrganizationsClient) -> SourceContext:
    return SourceContext(
        account_id=MANAGEMENT_ACCOUNT_ID,
        endpoint_url=None,
        region_name=None,
        session=FakeSession(client),
    )


def _auth(client: FakeOrganizationsClient) -> FakeAuth:
    return FakeAuth(_ctx(client))


def test_organization_relationship_model_accepts_aws_field_names() -> None:
    relationship = OrganizationRelationship.model_validate(
        {
            "OrganizationId": ORGANIZATION_ID,
            "ParentId": ROOT_A_ID,
            "ParentType": "ROOT",
            "ChildId": OU_A_ID,
            "ChildType": "ORGANIZATIONAL_UNIT",
        }
    )

    assert relationship.organization_id == ORGANIZATION_ID
    assert relationship.parent_id == ROOT_A_ID
    assert relationship.parent_type == "ROOT"
    assert relationship.child_id == OU_A_ID
    assert relationship.child_type == "ORGANIZATIONAL_UNIT"
    assert relationship.child_name is None


def test_organization_requires_arn() -> None:
    record = _organization().model_dump(by_alias=True)
    del record["Organization"]["Arn"]

    with pytest.raises(ValidationError):
        Organization.model_validate(record)


def test_organization_source_skips_record_without_arn() -> None:
    client = FakeOrganizationsClient(
        {},
        organization={"Id": ORGANIZATION_ID, "FeatureSet": "ALL"},
    )

    rows = list(organizations.__wrapped__(_auth(client)))

    assert rows == []


def test_organization_relationship_rows_collect_complete_tree() -> None:
    pages = {
        (ROOT_A_ID, "ORGANIZATIONAL_UNIT"): [
            {"Children": [{"Id": OU_A_ID, "Type": "ORGANIZATIONAL_UNIT"}]},
            {"Children": [{"Id": OU_B_ID, "Type": "ORGANIZATIONAL_UNIT"}]},
        ],
        (ROOT_A_ID, "ACCOUNT"): [
            {"Children": [{"Id": "111111111111", "Type": "ACCOUNT"}]}
        ],
        (OU_A_ID, "ORGANIZATIONAL_UNIT"): [
            {"Children": [{"Id": NESTED_OU_ID, "Type": "ORGANIZATIONAL_UNIT"}]}
        ],
        (OU_A_ID, "ACCOUNT"): [
            {"Children": [{"Id": "222222222222", "Type": "ACCOUNT"}]}
        ],
        (OU_B_ID, "ACCOUNT"): [
            {"Children": [{"Id": "333333333333", "Type": "ACCOUNT"}]}
        ],
        (NESTED_OU_ID, "ACCOUNT"): [
            {"Children": [{"Id": "444444444444", "Type": "ACCOUNT"}]}
        ],
        (ROOT_B_ID, "ACCOUNT"): [
            {"Children": [{"Id": "555555555555", "Type": "ACCOUNT"}]}
        ],
    }
    client = FakeOrganizationsClient(
        pages,
        accounts=[
            {"Id": "111111111111", "Name": "Production", "State": "ACTIVE"},
            {"Id": "222222222222", "Name": "Development", "State": "ACTIVE"},
        ],
    )

    rows = list(_organization_relationship_rows(_organization(), client))

    relationships = {
        (row["ParentId"], row["ParentType"], row["ChildId"], row["ChildType"])
        for row in rows
    }
    assert relationships == {
        (ROOT_A_ID, "ROOT", OU_A_ID, "ORGANIZATIONAL_UNIT"),
        (ROOT_A_ID, "ROOT", OU_B_ID, "ORGANIZATIONAL_UNIT"),
        (ROOT_A_ID, "ROOT", "111111111111", "ACCOUNT"),
        (OU_A_ID, "ORGANIZATIONAL_UNIT", NESTED_OU_ID, "ORGANIZATIONAL_UNIT"),
        (OU_A_ID, "ORGANIZATIONAL_UNIT", "222222222222", "ACCOUNT"),
        (OU_B_ID, "ORGANIZATIONAL_UNIT", "333333333333", "ACCOUNT"),
        (NESTED_OU_ID, "ORGANIZATIONAL_UNIT", "444444444444", "ACCOUNT"),
        (ROOT_B_ID, "ROOT", "555555555555", "ACCOUNT"),
    }
    assert {row["OrganizationId"] for row in rows} == {ORGANIZATION_ID}
    assert len(client.paginator.calls) == 11
    assert {
        row["ChildId"]: row.get("ChildName")
        for row in rows
        if row["ChildType"] == "ACCOUNT"
    }["111111111111"] == "Production"


def test_organization_relationship_transformer_emits_validated_rows() -> None:
    pages = {
        (ROOT_A_ID, "ACCOUNT"): [
            {"Children": [{"Id": "111111111111", "Type": "ACCOUNT"}]}
        ]
    }
    client = FakeOrganizationsClient(
        pages,
        accounts=[{"Id": "111111111111", "Name": "Production", "State": "ACTIVE"}],
    )
    organization_resource = dlt.resource([_organization()], name="test_organizations")
    relationships_resource = organization_resource | organization_relationships(
        _auth(client)
    )

    rows = list(relationships_resource)

    assert rows == [
        {
            "OrganizationId": ORGANIZATION_ID,
            "ParentId": ROOT_A_ID,
            "ParentType": "ROOT",
            "ChildId": "111111111111",
            "ChildType": "ACCOUNT",
            "ChildName": "Production",
        }
    ]
