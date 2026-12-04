"""Expected OHAWS-72 behavior against real collection transformers, offline."""

import logging
from importlib import import_module
from types import SimpleNamespace

import dlt
import pytest
from botocore.exceptions import ClientError, ConnectTimeoutError, ReadTimeoutError
from dlt.extract.exceptions import ResourceExtractionError

from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion

ACCOUNT = "111111111111"
OTHER_ACCOUNT = "222222222222"
REGION = "me-south-1"
OTHER_REGION = "us-east-1"
ENDPOINT = "https://fixture.invalid"
CASES = [
    ("cloudformation", "cloudformation_stack_sets", "ListStackSets", ReadTimeoutError),
    ("ec2", "ec2_instances", "DescribeInstances", ConnectTimeoutError),
    ("ec2", "ec2_instances", "DescribeInstances", RuntimeError),
    ("ec2", "ec2_instances", "DescribeInstances", ClientError),
]


@pytest.mark.parametrize(("service", "name", "operation", "error_type"), CASES)
def test_later_page_failure_preserves_inventory_and_continues(
    service,
    name,
    operation,
    error_type,
    caplog,
):
    if error_type is ClientError:
        code = "UnauthorizedOperation"
        failure = ClientError({"Error": {"Code": code}}, operation)
    elif error_type is RuntimeError:
        code = error_type.__name__
        failure = error_type("synthetic-secret-value")
    else:
        code = error_type.__name__
        failure = error_type(endpoint_url=ENDPOINT)

    class FixtureAuth(dict):
        failures = CollectionFailures()

    read_scopes = []
    auth = FixtureAuth()

    def client_for(account):
        def client(service_name, *, region_name, endpoint_url):
            assert service_name == service

            def paginate(**kwargs):
                read_scopes.append((account, region_name))
                if service == "ec2":
                    yield {
                        "Reservations": [{"Instances": [{"InstanceId": "i-fixture"}]}]
                    }
                else:
                    yield {
                        "Summaries": [
                            {"StackSetName": "fixture", "StackSetId": "fixture-id"}
                        ]
                    }
                if (account, region_name) == (ACCOUNT, REGION):
                    raise failure

            def describe_stack_set(**kwargs):
                arn = f"arn:aws:cloudformation:{region_name}:{account}:stackset/fixture-id"
                return {"StackSet": {"StackSetName": "fixture", "StackSetARN": arn}}

            return SimpleNamespace(
                get_paginator=lambda name: SimpleNamespace(paginate=paginate),
                describe_stack_set=describe_stack_set,
            )

        return client

    scopes = [(ACCOUNT, REGION), (ACCOUNT, OTHER_REGION), (OTHER_ACCOUNT, OTHER_REGION)]
    for account in {ACCOUNT, OTHER_ACCOUNT}:
        auth[account] = SimpleNamespace(
            account_id=account,
            endpoint_url=None,
            session=SimpleNamespace(client=client_for(account)),
        )
    regions = dlt.resource(
        [AWSRegion(AccountId=account, RegionName=region) for account, region in scopes],
        name="fixture_regions",
    )
    transform = getattr(import_module(f"openhound_aws.resources.{service}"), name)
    seen = []
    with caplog.at_level(logging.INFO):
        try:
            for row in regions | transform(auth):
                seen.append((row.account_id, row.region))
        except ResourceExtractionError as error:
            pytest.fail(
                f"{service}:{operation} {error_type.__name__} escaped after first-page "
                f"inventory {seen}. Reached scopes {read_scopes}. "
                f"The failed scope should end and independent scopes should continue. {error}",
                pytrace=False,
            )
        auth.failures.log_summary()
    assert set(seen) == set(scopes), (
        f"Expected yielded records from all three scopes, saw {seen}"
    )
    assert set(read_scopes) == set(scopes)
    assert "synthetic-secret-value" not in caplog.text
    assert any(
        all(
            part in line
            for part in (
                f"operation={service}:{operation}",
                f"error_code={code}",
                f"account={ACCOUNT}",
                f"region={REGION}",
                "count=1",
            )
        )
        for line in caplog.messages
    ), f"Missing scoped {service}:{operation} failure in summary: {caplog.text}"
