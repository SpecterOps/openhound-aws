import dlt
import pytest
from botocore.exceptions import ClientError

from openhound_aws.auth import BucketPolicyConfiguration
from openhound_aws.models.account import Account
from openhound_aws.models.s3_bucket import S3Bucket
from openhound_aws.resources.common import safe_defer
from openhound_aws.resources.organizations import _organization_policies
from openhound_aws.resources.s3 import all_resources, s3_buckets, s3_objects

ACCOUNT_ID = "123456789012"
BUCKET_NAME = "restricted-tags"


def _bucket_policy(*rules: dict) -> BucketPolicyConfiguration:
    return BucketPolicyConfiguration.from_init_value(
        {
            "include": True,
            "max_objects": 10,
            "rule": list(rules),
        }
    )


def _client_error(code: str = "AccessDenied") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": "denied"}},
        "TestOperation",
    )


def test_safe_defer_drops_aws_api_failures() -> None:
    @safe_defer
    def deferred_call():
        raise _client_error()

    assert deferred_call()() is None


def test_safe_defer_reports_programming_errors(caplog) -> None:
    import logging

    caplog.set_level(logging.INFO)

    @safe_defer
    def deferred_call():
        raise ValueError("invalid resource data")

    assert deferred_call()() is None
    assert "ValueError" in caplog.text
    assert "invalid resource data" not in caplog.text


class FakeObjectPaginator:
    def __init__(self, objects: list[dict]):
        self.objects = objects

    def paginate(self, **kwargs):
        assert kwargs["Bucket"] == BUCKET_NAME
        assert kwargs["PaginationConfig"] == {"MaxItems": 10}
        yield {"Contents": self.objects}


class FakeS3:
    def __init__(
        self,
        tag_error: str = "AccessDenied",
        objects: list[dict] | None = None,
    ):
        self.tag_error = tag_error
        self.objects = objects or []

    def list_buckets(self):
        return {"Buckets": [{"Name": BUCKET_NAME}]}

    def get_bucket_location(self, Bucket: str):
        assert Bucket == BUCKET_NAME
        return {"LocationConstraint": "us-east-2"}

    def get_bucket_acl(self, Bucket: str):
        return {}

    def get_bucket_policy(self, Bucket: str):
        return {}

    def get_bucket_policy_status(self, Bucket: str):
        return {}

    def get_public_access_block(self, Bucket: str):
        return {}

    def get_bucket_ownership_controls(self, Bucket: str):
        return {}

    def get_bucket_tagging(self, Bucket: str):
        raise _client_error(self.tag_error)

    def get_paginator(self, operation_name: str):
        assert operation_name == "list_objects_v2"
        return FakeObjectPaginator(self.objects)


class FakeSession:
    region_name = "us-east-1"

    def __init__(self, s3: FakeS3):
        self.s3 = s3

    def client(self, service_name: str, **kwargs):
        assert service_name == "s3"
        return self.s3


def test_s3_bucket_collection_keeps_bucket_when_tag_access_is_denied() -> None:
    s3 = FakeS3()
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "region_name": "us-east-1",
            "session": FakeSession(s3),
        },
    )()
    auth = {ACCOUNT_ID: context}
    account_resource = dlt.resource(
        [Account.model_validate({"AccountId": ACCOUNT_ID})],
        name="test_s3_accounts",
    )

    rows = list(account_resource | s3_buckets(auth, _bucket_policy()))

    assert len(rows) == 1
    assert rows[0].arn == f"arn:aws:s3:::{BUCKET_NAME}"
    assert rows[0].tags == []
    assert rows[0].tags_known is False


def test_s3_bucket_collection_marks_missing_tag_set_as_known() -> None:
    s3 = FakeS3(tag_error="NoSuchTagSet")
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "region_name": "us-east-1",
            "session": FakeSession(s3),
        },
    )()
    account_resource = dlt.resource(
        [Account.model_validate({"AccountId": ACCOUNT_ID})],
        name="test_s3_accounts_without_tags",
    )

    rows = list(
        account_resource
        | s3_buckets(
            {ACCOUNT_ID: context},
            _bucket_policy(),
        )
    )

    assert len(rows) == 1
    assert rows[0].tags == []
    assert rows[0].tags_known is True


@pytest.mark.parametrize(
    ("location", "expected_region"),
    [
        ({"LocationConstraint": "EU"}, "eu-west-1"),
        ({"LocationConstraint": None}, "us-east-1"),
        ({}, "us-east-1"),
        ({"LocationConstraint": "eu-west-1"}, "eu-west-1"),
        ({"LocationConstraint": "us-east-2"}, "us-east-2"),
    ],
)
def test_s3_bucket_collection_selects_bucket_region(
    location: dict[str, str | None], expected_region: str
) -> None:
    class DiscoveryS3(FakeS3):
        def get_bucket_location(self, Bucket: str) -> dict[str, str | None]:
            assert Bucket == BUCKET_NAME
            return location

    requested_regions: list[str | None] = []
    regional_s3 = FakeS3(tag_error="NoSuchTagSet")

    class RegionalSession(FakeSession):
        def client(self, service_name: str, **kwargs: str | None) -> FakeS3:
            assert service_name == "s3"
            region_name = kwargs.get("region_name")
            requested_regions.append(region_name)
            return self.s3 if region_name is None else regional_s3

    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "region_name": "us-east-1",
            "session": RegionalSession(DiscoveryS3()),
        },
    )()
    account_resource = dlt.resource(
        [Account.model_validate({"AccountId": ACCOUNT_ID})],
        name="test_s3_bucket_regions",
    )

    rows = list(account_resource | s3_buckets({ACCOUNT_ID: context}, _bucket_policy()))

    assert requested_regions == [None, expected_region]
    assert len(rows) == 1
    assert rows[0].region == expected_region
    assert rows[0].arn == f"arn:aws:s3:::{BUCKET_NAME}"
    assert rows[0].tags_known is True


def test_s3_object_collection_applies_object_whitelist() -> None:
    s3 = FakeS3(
        objects=[
            {"Key": "included.txt"},
            {"Key": "ignored.log"},
            {"Key": "blocked-secret.txt"},
        ]
    )
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "region_name": "us-east-1",
            "session": FakeSession(s3),
        },
    )()
    bucket_resource = dlt.resource(
        [
            S3Bucket.model_validate(
                {
                    "AccountId": ACCOUNT_ID,
                    "Arn": f"arn:aws:s3:::{BUCKET_NAME}",
                    "Region": "us-east-1",
                    "Bucket": {"Name": BUCKET_NAME},
                }
            )
        ],
        name="test_s3_object_buckets",
    )
    bucket_policy = _bucket_policy(
        {
            "include": True,
            "match_bucket": f"^{BUCKET_NAME}$",
        },
        {
            "include": True,
            "match_object": r".*\.txt$",
        },
        {
            "include": False,
            "match_object": r"^blocked-",
        },
    )

    rows = list(
        bucket_resource
        | s3_objects(
            {ACCOUNT_ID: context},
            bucket_policy,
        )
    )

    assert [row.object.key for row in rows] == ["included.txt"]


@pytest.mark.parametrize(
    "bucket_policy",
    [
        BucketPolicyConfiguration.from_init_value(
            {
                "include": True,
                "max_objects": 0,
                "rule": [
                    {
                        "include": True,
                        "match_bucket": f"^{BUCKET_NAME}$",
                    }
                ],
            }
        ),
        _bucket_policy(),
    ],
)
def test_s3_object_collection_stops_before_aws_for_disabled_or_unlisted_bucket(
    bucket_policy: BucketPolicyConfiguration,
) -> None:
    bucket_resource = dlt.resource(
        [
            S3Bucket.model_validate(
                {
                    "AccountId": ACCOUNT_ID,
                    "Arn": f"arn:aws:s3:::{BUCKET_NAME}",
                    "Region": "us-east-1",
                    "Bucket": {"Name": BUCKET_NAME},
                }
            )
        ],
        name="test_s3_object_collection_disabled",
    )

    assert list(bucket_resource | s3_objects({}, bucket_policy)) == []


def test_s3_source_keeps_object_inventory_out_of_resource_identities() -> None:
    account_resource = dlt.resource(
        [Account.model_validate({"AccountId": ACCOUNT_ID})],
        name="test_s3_source_accounts",
    )

    resources = all_resources(account_resource, {}, _bucket_policy())

    assert [resource.name for resource in resources] == [
        "s3_buckets",
        "s3_objects",
        "s3_account_public_access_blocks",
        "s3_resource_policy",
        "s3_bucket_resource_identity",
    ]


class FakePolicyPaginator:
    def __init__(self, pages=None, error=None):
        self.pages = pages or []
        self.error = error

    def paginate(self, **kwargs):
        if self.error:
            raise self.error
        yield from self.pages


class FakeOrganizations:
    class exceptions:
        AWSOrganizationsNotInUseException = type(
            "AWSOrganizationsNotInUseException", (Exception,), {}
        )
        AccessDeniedException = type("AccessDeniedException", (Exception,), {})

    def describe_policy(self, PolicyId: str):
        raise _client_error()

    def get_paginator(self, operation_name: str):
        if operation_name == "list_policies":
            return FakePolicyPaginator(
                [{"Policies": [{"Id": "p-example", "Name": "Example"}]}]
            )
        if operation_name == "list_targets_for_policy":
            return FakePolicyPaginator(error=_client_error())
        raise AssertionError(operation_name)


def test_org_policy_keeps_summary_when_hydration_is_denied() -> None:
    organizations = FakeOrganizations()
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "session": type(
                "Session",
                (),
                {"client": lambda self, service_name, **kwargs: organizations},
            )(),
        },
    )()
    auth = type("Auth", (), {"organization_ctx": context})()

    deferred_policy = next(iter(_organization_policies(auth, "SERVICE_CONTROL_POLICY")))
    policy = deferred_policy()

    assert policy["Id"] == "p-example"
    assert policy["AccountId"] == ACCOUNT_ID
    assert policy["Targets"] == []
    assert "Content" not in policy
