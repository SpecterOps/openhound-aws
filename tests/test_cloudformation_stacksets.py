from collections.abc import Iterator
from typing import Any

from botocore.exceptions import ClientError
import pytest
from pydantic import ValidationError

from openhound_aws.graph import AWSNode, account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models import AWSRegion
from openhound_aws.models.cloudformation import CloudFormationStackSet
from openhound_aws.source import SourceContext, cloudformation_stack_sets

ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
STACK_SET_ARN = f"arn:aws:cloudformation:{REGION}:{ACCOUNT_ID}:stackset/orgwide:abcd"


class _FakePaginator:
    def __init__(
        self,
        pages: list[dict[str, Any]] | None = None,
        error: ClientError | None = None,
    ) -> None:
        self._pages = pages or []
        self._error = error

    def paginate(self) -> Iterator[dict[str, Any]]:
        if self._error:
            raise self._error

        yield from self._pages


class _FakeCloudFormationClient:
    def __init__(
        self,
        pages: list[dict[str, Any]] | None = None,
        details: dict[str, dict[str, Any]] | None = None,
        list_error: ClientError | None = None,
    ) -> None:
        self._pages = pages or []
        self._details = details or {}
        self._list_error = list_error

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "list_stack_sets"
        return _FakePaginator(self._pages, self._list_error)

    def describe_stack_set(self, *, StackSetName: str) -> dict[str, Any]:
        return {"StackSet": self._details.get(StackSetName, {})}


class _FakeSession:
    def __init__(self, client: _FakeCloudFormationClient) -> None:
        self._client = client

    def client(
        self,
        service_name: str,
        *,
        region_name: str | None = None,
        endpoint_url: str | None = None,
    ) -> _FakeCloudFormationClient:
        assert service_name == "cloudformation"
        assert region_name == REGION
        assert endpoint_url is None
        return self._client


def _stack_set_record() -> dict[str, Any]:
    return {
        "AccountId": ACCOUNT_ID,
        "Region": REGION,
        "StackSet": {
            "StackSetName": "orgwide",
            "StackSetId": "orgwide:abcd",
            "StackSetARN": STACK_SET_ARN,
            "PermissionModel": "SELF_MANAGED",
            "Status": "ACTIVE",
            "AdministrationRoleARN": (
                f"arn:aws:iam::{ACCOUNT_ID}:role/AWSCloudFormationStackSetAdministrationRole"
            ),
            "ExecutionRoleName": "AWSCloudFormationStackSetExecutionRole",
        },
    }


def _region() -> AWSRegion:
    return AWSRegion.model_validate({"RegionName": REGION})


def _source_context(client: _FakeCloudFormationClient) -> SourceContext:
    return SourceContext(
        account_id=ACCOUNT_ID,
        endpoint_url=None,
        region_name=None,
        session=_FakeSession(client),
    )


def _client_error(code: str) -> ClientError:
    return ClientError(
        error_response={"Error": {"Code": code, "Message": code}},
        operation_name="ListStackSets",
    )


def test_cloudformation_stack_set_node_properties() -> None:
    stack_set = CloudFormationStackSet.model_validate(_stack_set_record())
    node = stack_set.as_node

    assert node.kinds == [nk.CLOUDFORMATION_STACK_SET]
    assert node.id == AWSNode.guid(
        STACK_SET_ARN,
        nk.CLOUDFORMATION_STACK_SET,
        ACCOUNT_ID,
        REGION,
    )
    assert node.properties.name == f"{ACCOUNT_ID}:orgwide"
    assert node.properties.displayname == "orgwide"
    assert node.properties.aws_account_id == ACCOUNT_ID
    assert node.properties.aws_region == REGION
    assert node.properties.arn == STACK_SET_ARN
    assert node.properties.environmentid == account_node_id(ACCOUNT_ID)
    assert node.properties.permission_model == "SELF_MANAGED"
    assert node.properties.status == "ACTIVE"
    assert node.properties.administration_role_arn == (
        f"arn:aws:iam::{ACCOUNT_ID}:role/AWSCloudFormationStackSetAdministrationRole"
    )
    assert (
        node.properties.execution_role_name == "AWSCloudFormationStackSetExecutionRole"
    )


def test_cloudformation_stack_set_emits_account_contains_edge() -> None:
    stack_set = CloudFormationStackSet.model_validate(_stack_set_record())
    edges = list(stack_set.edges)

    assert len(edges) == 1
    edge = edges[0]
    assert edge.kind == ek.CONTAINS
    assert edge.start.kind == nk.ACCOUNT
    assert edge.end.value == stack_set.as_node.id
    assert edge.end.match_by == "id"


def test_cloudformation_stack_set_requires_arn() -> None:
    record = _stack_set_record()
    del record["StackSet"]["StackSetARN"]

    with pytest.raises(ValidationError):
        CloudFormationStackSet.model_validate(record)


def test_cloudformation_stack_sets_source_describes_stack_sets() -> None:
    client = _FakeCloudFormationClient(
        pages=[
            {
                "Summaries": [
                    {"StackSetName": "orgwide"},
                    {"StackSetName": "missing-arn"},
                    {},
                ]
            }
        ],
        details={
            "orgwide": _stack_set_record()["StackSet"],
            "missing-arn": {"StackSetName": "missing-arn"},
        },
    )

    records = list(
        cloudformation_stack_sets.__wrapped__(_region(), _source_context(client))
    )

    assert records == [_stack_set_record()]


def test_cloudformation_stack_sets_source_skips_access_denied() -> None:
    client = _FakeCloudFormationClient(list_error=_client_error("AccessDenied"))

    records = list(
        cloudformation_stack_sets.__wrapped__(_region(), _source_context(client))
    )

    assert records == []
