"""Focused OHAWS-68 review probes; adopt in the existing tests/ directory."""

import logging
from types import SimpleNamespace

import dlt
from botocore.exceptions import ClientError, ReadTimeoutError
from test_collection_read_errors import LambdaClient, PolicyS3
from test_deferred_resources import _bucket_policy

from openhound_aws.auth import AWSAuth
from openhound_aws.models import Account, AWSRegion
from openhound_aws.resources.account import accounts
from openhound_aws.resources.lambda_function import lambda_functions
from openhound_aws.resources.s3 import s3_buckets

ACCOUNT = "123456789012"
OTHER = "210987654321"


def loaded_auth(tmp_path, client):
    auth = AWSAuth(tmp_path / "unused")
    auth._loaded = True
    context = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=client, region_name="us-east-1"),
    )
    auth._contexts[ACCOUNT] = context
    return auth


def test_metadata_client_denial_keeps_authenticated_accounts(tmp_path, caplog):
    def client(service, **kwargs):
        assert service == "organizations"
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole")

    auth = loaded_auth(tmp_path, client)
    auth._management_ctx = auth._contexts[ACCOUNT]
    auth._contexts[OTHER] = SimpleNamespace(account_id=OTHER)
    with caplog.at_level(logging.INFO):
        rows = list(accounts(auth))
        auth.log_summary()
    assert {row.account_id for row in rows} == {ACCOUNT, OTHER}


def test_transport_failures_keep_distinct_operations(tmp_path, caplog):
    class Client(LambdaClient):
        def get_policy(self, **kwargs):
            raise ReadTimeoutError(endpoint_url="https://lambda.example")

        def get_function_url_config(self, **kwargs):
            raise ReadTimeoutError(endpoint_url="https://lambda.example")

    auth = loaded_auth(tmp_path, lambda *a, **kw: Client("unused"))
    with caplog.at_level(logging.INFO):
        rows = list(
            dlt.resource(
                [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
                name="review_lambda_region",
            )
            | lambda_functions(auth)
        )
        auth.log_summary()
    assert len(rows) == 1 and rows[0].collection_partial
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "lambda:GetPolicy" in summary
    assert "lambda:GetFunctionUrlConfig" in summary


def test_s3_denial_summary_uses_known_bucket_region(tmp_path, caplog):
    auth = loaded_auth(tmp_path, lambda *a, **kw: PolicyS3("AccessDenied"))
    with caplog.at_level(logging.INFO):
        rows = list(
            dlt.resource([Account(AccountId=ACCOUNT)], name="review_s3_account")
            | s3_buckets(auth, _bucket_policy())
        )
        auth.log_summary()
    assert len(rows) == 1 and rows[0].region == "us-east-2"
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "s3:GetBucketPolicy" in summary
    assert "region=us-east-2" in summary
