"""Malformed SDK operation metadata must not prevent reporting or continuation."""

import logging

import pytest
from botocore.exceptions import ClientError

from openhound_aws.collection_errors import (
    CollectionFailures,
    CollectionScope,
    bind_scope,
)
from openhound_aws.resources.common import ReadErrors


@pytest.mark.parametrize(
    "operation", [None, "", 17, {}, ["synthetic-secret"], b"synthetic-secret"]
)
def test_optional_read_keeps_context_with_non_string_operation(operation, caplog):
    failures = CollectionFailures()
    arn = "arn:aws:ssm:us-east-1:111111111111:parameter/known"
    scope = CollectionScope(
        failures=failures, service="ssm", account="111111111111", region="us-east-1"
    )
    errors = ReadErrors(arn, "ssm")
    with bind_scope(scope), caplog.at_level(logging.INFO):
        with errors.capture("tags", operation="ListTagsForResource"):
            raise ClientError(
                {"Error": {"Code": "InternalError", "Message": "synthetic-secret"}},
                operation,
            )
        failures.log_summary()
    assert errors.fields["CollectionPartial"] is True
    assert errors.fields["UnknownAttributes"] == ["tags"]
    assert failures.calls == {
        (
            "ssm:ListTagsForResource",
            "InternalError",
            "111111111111",
            "us-east-1",
            arn,
        ): 1
    }
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
