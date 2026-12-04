"""Optional AWS reads retain resources and distinguish unknown from absent."""

import json
from types import SimpleNamespace

import dlt
import pytest
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    EndpointConnectionError,
    ReadTimeoutError,
)
from test_deferred_resources import FakeS3, FakeSession, _bucket_policy

from openhound_aws.models import Account, AWSRegion
from openhound_aws.resources.lambda_function import lambda_functions
from openhound_aws.resources.s3 import s3_buckets

ACCOUNT = "123456789012"
ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:example"


class LambdaClient:
    def __init__(self, code):
        self.code = code

    def get_paginator(self, operation):
        return SimpleNamespace(
            paginate=lambda: [
                {"Functions": [{"FunctionName": "example", "FunctionArn": ARN}]}
            ]
        )

    def get_policy(self, **kwargs):
        raise ClientError(
            {"Error": {"Code": self.code}, "ResponseMetadata": {"HTTPStatusCode": 403}},
            "GetPolicy",
        )

    def get_function_url_config(self, **kwargs):
        return {"FunctionUrl": "https://example", "AuthType": "AWS_IAM"}

    def list_tags(self, **kwargs):
        return {"Tags": {}}


def collect_lambda(client):
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: client),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")], name="test_read_regions"
    )
    rows = list(regions | lambda_functions({ACCOUNT: ctx}))
    assert len(rows) == 1
    return rows[0]


@pytest.mark.parametrize(
    "code", ["AccessDenied", "InvalidSignatureException", "ThrottlingException"]
)
def test_lambda_failed_policy_is_unknown_and_collection_is_partial(code, caplog):
    function = collect_lambda(LambdaClient(code))
    properties = function.as_node.properties
    assert function.policy is None
    assert properties.unknown_attributes == ["resource_policy"]
    assert properties.collection_partial is True
    assert json.loads(properties.collection_errors) == [
        {
            "resource_arn": ARN,
            "operation": "lambda:GetPolicy",
            "attribute": "resource_policy",
            "error_code": code,
        }
    ]
    assert "collection is partial" in caplog.text
    assert (
        ARN in caplog.text and "lambda:GetPolicy" in caplog.text and code in caplog.text
    )


def test_lambda_absent_policy_is_known(caplog):
    function = collect_lambda(LambdaClient("ResourceNotFoundException"))
    assert function.policy is None
    assert function.as_node.properties.unknown_attributes == []
    assert function.as_node.properties.collection_partial is False
    assert "collection is partial" not in caplog.text


def collect_bucket(client):
    ctx = SimpleNamespace(
        account_id=ACCOUNT, endpoint_url=None, session=FakeSession(client)
    )
    accounts = dlt.resource([Account(AccountId=ACCOUNT)], name="test_read_accounts")
    rows = list(accounts | s3_buckets({ACCOUNT: ctx}, _bucket_policy()))
    assert len(rows) == 1
    return rows[0]


class PolicyS3(FakeS3):
    def __init__(self, code):
        super().__init__(tag_error="NoSuchTagSet")
        self.code = code

    def get_bucket_policy(self, **kwargs):
        raise ClientError(
            {"Error": {"Code": self.code}, "ResponseMetadata": {"HTTPStatusCode": 403}},
            "GetBucketPolicy",
        )


@pytest.mark.parametrize(
    "code", ["AccessDenied", "InvalidSignatureException", "SlowDown"]
)
def test_s3_failed_policy_is_unknown_and_collection_is_partial(code, caplog):
    bucket = collect_bucket(PolicyS3(code))
    assert bucket.policy is None
    assert bucket.has_bucket_policy is None
    assert bucket.as_node.properties.unknown_attributes == ["bucket_policy"]
    assert bucket.as_node.properties.collection_partial is True
    assert code in caplog.text and "s3:GetBucketPolicy" in caplog.text
    assert bucket.arn in caplog.text and "collection is partial" in caplog.text


def test_s3_absent_policy_is_known(caplog):
    bucket = collect_bucket(PolicyS3("NoSuchBucketPolicy"))
    assert bucket.policy is None
    assert bucket.has_bucket_policy is False
    assert bucket.as_node.properties.unknown_attributes == []
    assert bucket.as_node.properties.collection_partial is False
    assert "collection is partial" not in caplog.text


@pytest.mark.parametrize(
    "service, code", [("lambda", "TooManyRequestsException"), ("s3", "SlowDown")]
)
def test_policy_throttling_is_retried_by_botocore_then_reported(
    service, code, monkeypatch, caplog
):
    """Inject HTTP failures below botocore so its real retry handlers execute."""
    import boto3
    from botocore.awsrequest import AWSResponse
    from botocore.config import Config

    client = boto3.client(
        service,
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        config=Config(retries={"mode": "adaptive", "max_attempts": 1}),
    )
    requests = []
    body = (
        json.dumps({"Type": "User", "message": "throttled"}).encode()
        if service == "lambda"
        else b"<Error><Code>SlowDown</Code><Message>throttled</Message></Error>"
    )

    class Raw:
        def stream(self, **kwargs):
            yield body

    def send(request):
        requests.append(request)
        return AWSResponse(
            request.url,
            429 if service == "lambda" else 503,
            {"x-amzn-errortype": code, "content-type": "application/json"},
            Raw(),
        )

    monkeypatch.setattr(client._endpoint.http_session, "send", send)
    # Remove random retry delay; keep the real retry decision/budget and limiter.
    monkeypatch.setattr("botocore.endpoint.time.sleep", lambda delay: None)
    if service == "lambda":
        adapter = LambdaClient(code)
        adapter.get_policy = client.get_policy
        resource = collect_lambda(adapter)
        attribute = "resource_policy"
    else:
        adapter = PolicyS3(code)
        adapter.get_bucket_policy = client.get_bucket_policy
        resource = collect_bucket(adapter)
        attribute = "bucket_policy"
    assert len(requests) == 2
    assert resource.as_node.properties.unknown_attributes == [attribute]
    assert resource.as_node.properties.collection_partial
    assert code in caplog.text


@pytest.mark.parametrize("after_conversion", [False, True])
def test_failed_policy_metadata_survives_collection_output_and_node_conversion(
    tmp_path, caplog, monkeypatch, after_conversion
):
    import gzip
    from dataclasses import asdict

    from openhound.core.collect import Collector
    from openhound.core.progress import Progress

    from openhound_aws.models import LambdaFunction

    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    if after_conversion:
        from openhound.core.convert import Converter

        previous = Converter(
            "previous_graph", tmp_path / "input", None, tmp_path / "graph"
        ).pipeline
        assert previous.is_active

    # Source schemas otherwise inherit the active graph destination's direct naming.
    monkeypatch.setenv("SCHEMA__NAMING", "snake_case")
    client = LambdaClient("InvalidSignatureException")
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: client),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
        name="test_output_regions",
    )
    source = dlt.source(
        lambda: regions | lambda_functions({ACCOUNT: ctx}), name="aws"
    )()
    # Preprocessing/conversion can disable compression in DLT global config.
    monkeypatch.setenv("DATA_WRITER__DISABLE_COMPRESSION", "false")
    output = tmp_path / "raw"
    result = Collector("read_failure", output, progress=Progress.log).run(source)
    assert not result.has_failed_jobs
    records = []
    for path in output.rglob("*.jsonl.gz"):
        if "lambda_functions" in path.parts:
            with gzip.open(path, "rt") as stream:
                records.extend(json.loads(line) for line in stream)
    assert len(records) == 1
    assert records[0]["collection_partial"] is True
    assert records[0]["unknown_attributes"] == ["resource_policy"]
    restored = LambdaFunction.model_validate(records[0])
    properties = asdict(restored.as_node.properties)
    assert properties["collection_partial"] is True
    assert properties["unknown_attributes"] == ["resource_policy"]
    assert (
        json.loads(properties["collection_errors"])[0]["error_code"]
        == "InvalidSignatureException"
    )
    assert "collection is partial" in caplog.text


@pytest.mark.parametrize(
    "operation, attribute, absence",
    [
        ("get_bucket_acl", "acl", None),
        ("get_bucket_policy_status", "policy_is_public", "NoSuchBucketPolicy"),
        (
            "get_public_access_block",
            "public_access_block",
            "NoSuchPublicAccessBlockConfiguration",
        ),
        (
            "get_bucket_ownership_controls",
            "ownership_controls",
            "OwnershipControlsNotFoundError",
        ),
        ("get_bucket_tagging", "tags", "NoSuchTagSet"),
    ],
)
def test_other_s3_reads_distinguish_absence_from_failure(
    operation, attribute, absence, caplog
):
    def client_with_error(code):
        client = FakeS3(tag_error="NoSuchTagSet")

        def fail(**kwargs):
            raise ClientError({"Error": {"Code": code}}, operation)

        setattr(client, operation, fail)
        return client

    bucket = collect_bucket(client_with_error("AccessDenied"))
    assert bucket.as_node.properties.unknown_attributes == [attribute]
    assert bucket.as_node.properties.collection_partial
    assert operation in caplog.text and bucket.arn in caplog.text
    if absence:
        caplog.clear()
        bucket = collect_bucket(client_with_error(absence))
        assert bucket.as_node.properties.unknown_attributes == []
        assert not bucket.as_node.properties.collection_partial
        assert "collection is partial" not in caplog.text


def test_lambda_url_and_tag_failures_do_not_claim_absence(caplog):
    client = LambdaClient("ResourceNotFoundException")

    def fail_url(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetFunctionUrlConfig")

    def fail_tags(**kwargs):
        raise ClientError({"Error": {"Code": "InvalidSignatureException"}}, "ListTags")

    client.get_function_url_config = fail_url
    client.list_tags = fail_tags
    function = collect_lambda(client)
    properties = function.as_node.properties
    assert properties.unknown_attributes == ["function_url_config", "tags"]
    assert properties.has_function_url is None
    assert properties.is_publicly_accessible is None
    assert (
        "lambda:GetFunctionUrlConfig" in caplog.text
        and "lambda:ListTags" in caplog.text
    )


def test_kms_failures_mark_every_failed_attribute_unknown():
    from openhound_aws.resources.kms import kms_keys

    key_arn = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/example"

    class KMS:
        def get_paginator(self, operation):
            if operation == "list_keys":
                return SimpleNamespace(
                    paginate=lambda: [{"Keys": [{"KeyId": "example"}]}]
                )

            def fail(**kwargs):
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException"}}, operation
                )

            return SimpleNamespace(paginate=fail)

        def describe_key(self, **kwargs):
            return {"KeyMetadata": {"KeyId": "example", "Arn": key_arn}}

        def get_key_policy(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "GetKeyPolicy"
            )

        def get_key_rotation_status(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "GetKeyRotationStatus"
            )

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: KMS()),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
        name="test_kms_read_regions",
    )
    [key] = list(regions | kms_keys({ACCOUNT: ctx}))
    assert key.as_node.properties.unknown_attributes == [
        "aliases",
        "grants",
        "key_policy",
        "key_rotation_enabled",
        "tags",
    ]
    assert len(json.loads(key.collection_errors)) == 5
    assert key.as_node.properties.collection_partial


@pytest.mark.parametrize("metadata_failure", [False, True])
def test_kms_bad_alias_keeps_siblings_and_unknown_status(metadata_failure, caplog):
    from openhound_aws.resources.kms import kms_keys

    key_arn = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/example"
    aliases = [
        {"TargetKeyId": "example", "AliasName": f"alias/{name}"}
        for name in ("before", "after")
    ]

    def paginator(operation):
        if operation == "list_keys":
            pages = [{"Keys": [{"KeyId": "example"}]}]
        elif operation == "list_aliases":
            pages = [{"Aliases": [aliases[0], None, aliases[1]]}]
        else:
            pages = [{}]
        return SimpleNamespace(paginate=lambda **kwargs: pages)

    def describe_key(**kwargs):
        if metadata_failure:
            raise RuntimeError("synthetic-secret")
        return {"KeyMetadata": {"KeyId": "example", "Arn": key_arn}}

    client = SimpleNamespace(
        get_paginator=paginator,
        describe_key=describe_key,
        get_key_policy=lambda **kwargs: {},
        get_key_rotation_status=lambda **kwargs: {},
    )
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *args, **kwargs: client),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
        name="test_kms_alias_items",
    )
    [key] = list(regions | kms_keys({ACCOUNT: ctx}))
    assert key.aliases == aliases
    assert key.collection_partial
    assert key.unknown_attributes == (
        ["aliases", "key_metadata"] if metadata_failure else ["aliases"]
    )
    assert len(json.loads(key.collection_errors)) == 1 + int(metadata_failure)
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


def test_ssm_tag_failure_is_retained():
    from openhound_aws.resources.ssm import ssm_parameters

    class SSM:
        def get_paginator(self, operation):
            return SimpleNamespace(
                paginate=lambda: [
                    {"Parameters": [{"Name": "/app/config", "Type": "String"}]}
                ]
            )

        def list_tags_for_resource(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "InvalidSignatureException"}}, "ListTagsForResource"
            )

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: SSM()),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
        name="test_ssm_read_regions",
    )
    [parameter] = list(regions | ssm_parameters({ACCOUNT: ctx}))
    assert parameter.as_node.properties.unknown_attributes == ["tags"]
    assert (
        json.loads(parameter.collection_errors)[0]["resource_arn"]
        == f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/app/config"
    )


def test_cloudformation_failed_details_preserve_stackset_identity():
    from openhound_aws.resources.cloudformation import cloudformation_stack_sets

    class CloudFormation:
        def get_paginator(self, operation):
            return SimpleNamespace(
                paginate=lambda **kw: [
                    {
                        "Summaries": [
                            {"StackSetName": "app", "StackSetId": "app:example"}
                        ]
                    }
                ]
            )

        def describe_stack_set(self, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeStackSet")

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: CloudFormation()),
    )
    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
        name="test_stackset_read_regions",
    )
    [stackset] = list(regions | cloudformation_stack_sets({ACCOUNT: ctx}))
    assert (
        stackset.arn
        == f"arn:aws:cloudformation:us-east-1:{ACCOUNT}:stackset/app:example"
    )
    assert stackset.as_node.properties.unknown_attributes == ["stack_set_details"]
    assert stackset.as_node.properties.collection_partial


@pytest.mark.parametrize("provider", ["saml", "oidc"])
def test_iam_provider_details_failures_are_unknown(provider):
    from openhound_aws.resources.iam import oidc_providers, saml_providers

    arn = f"arn:aws:iam::{ACCOUNT}:{provider}-provider/example"

    class IAM:
        def list_saml_providers(self):
            return {"SAMLProviderList": [{"Arn": arn}]}

        def list_open_id_connect_providers(self):
            return {"OpenIDConnectProviderList": [{"Arn": arn}]}

        def get_saml_provider(self, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetSAMLProvider")

        def get_open_id_connect_provider(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDenied"}}, "GetOpenIDConnectProvider"
            )

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: IAM()),
    )
    accounts = dlt.resource(
        [Account(AccountId=ACCOUNT)], name="test_provider_read_accounts"
    )
    transformer = saml_providers if provider == "saml" else oidc_providers
    rows = list(accounts | transformer({ACCOUNT: ctx}))
    assert len(rows) == 1
    assert rows[0].as_node.properties.unknown_attributes == ["provider_details"]
    assert rows[0].as_node.properties.collection_partial


def test_org_policy_content_and_targets_failures_are_unknown():
    from test_deferred_resources import FakeOrganizations

    from openhound_aws.models.org_policy import ServiceControlPolicy
    from openhound_aws.resources.organizations import _organization_policies

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **kw: FakeOrganizations()),
    )
    [deferred] = list(
        _organization_policies(
            SimpleNamespace(organization_ctx=ctx), "SERVICE_CONTROL_POLICY"
        )
    )
    policy = ServiceControlPolicy.model_validate(
        {
            **deferred(),
            "Arn": f"arn:aws:organizations::{ACCOUNT}:policy/o-example/service_control_policy/p-example",
            "Type": "SERVICE_CONTROL_POLICY",
        }
    )
    assert policy.as_node.properties.unknown_attributes == ["content", "targets"]
    assert policy.as_node.properties.collection_partial


@pytest.mark.parametrize(
    "code, unknown",
    [("AccessDenied", True), ("NoSuchPublicAccessBlockConfiguration", False)],
)
def test_account_public_access_block_distinguishes_absence_from_failure(code, unknown):
    from openhound_aws.resources.s3 import s3_account_public_access_blocks

    class S3Control:
        def get_public_access_block(self, **kwargs):
            raise ClientError({"Error": {"Code": code}}, "GetPublicAccessBlock")

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(
            region_name="us-east-1", client=lambda *a, **kw: S3Control()
        ),
    )
    accounts = dlt.resource(
        [Account(AccountId=ACCOUNT)], name="test_public_access_accounts"
    )
    [row] = list(accounts | s3_account_public_access_blocks({ACCOUNT: ctx}))
    assert row.get("CollectionPartial", False) is unknown
    assert row.get("UnknownAttributes", []) == (
        ["public_access_block"] if unknown else []
    )


def test_deferred_resource_failure_logs_known_arn_operation_and_code(caplog):
    from openhound_aws.resources.common import safe_defer

    @safe_defer
    def failed_detail(record):
        raise ClientError({"Error": {"Code": "InvalidSignatureException"}}, "GetPolicy")

    assert failed_detail({"FunctionArn": ARN})() is None
    assert ARN in caplog.text
    assert "GetPolicy" in caplog.text and "InvalidSignatureException" in caplog.text
    assert "collection is partial" in caplog.text


@pytest.mark.parametrize("code", ["NoSuchBucket", "ResourceNotFoundException", "404"])
def test_s3_policy_does_not_treat_other_not_found_codes_as_attribute_absence(code):
    bucket = collect_bucket(PolicyS3(code))
    assert bucket.has_bucket_policy is None
    assert bucket.as_node.properties.unknown_attributes == ["bucket_policy"]


def test_s3_tag_absence_allowlist_uses_the_documented_service_code():
    bucket = collect_bucket(FakeS3(tag_error="NoSuchTagSetError"))
    assert bucket.tags_known is False
    assert bucket.as_node.properties.unknown_attributes == ["tags"]


@pytest.mark.parametrize("service", ["lambda", "s3"])
@pytest.mark.parametrize(
    "error_type", [EndpointConnectionError, ReadTimeoutError, ConnectionClosedError]
)
def test_transport_failure_retains_resource_and_successful_attributes(
    service, error_type, caplog
):
    def fail(**kwargs):
        raise error_type(endpoint_url="https://aws.invalid")

    if service == "lambda":
        client = LambdaClient("ResourceNotFoundException")
        client.get_policy = fail
        resource = collect_lambda(client)
        attribute, operation = "resource_policy", "lambda:GetPolicy"
        assert resource.as_node.properties.has_function_url is True
    else:
        client = PolicyS3("NoSuchBucketPolicy")
        client.get_bucket_policy = fail
        resource = collect_bucket(client)
        attribute, operation = "bucket_policy", "s3:GetBucketPolicy"
        assert resource.has_bucket_policy is None
        assert resource.acl is not None

    properties = resource.as_node.properties
    assert properties.collection_partial is True
    assert properties.unknown_attributes == [attribute]
    assert json.loads(properties.collection_errors) == [
        {
            "resource_arn": resource.arn,
            "operation": operation,
            "attribute": attribute,
            "error_code": error_type.__name__,
        }
    ]
    assert operation in caplog.text and error_type.__name__ in caplog.text
    assert resource.arn in caplog.text


@pytest.mark.parametrize(
    "code", ["AccessDenied", "NoSuchPublicAccessBlockConfiguration", None, "transport"]
)
@pytest.mark.parametrize("existing_failure", [False, True])
def test_account_s3_read_status_survives_collection_preprocessing_and_conversion(
    tmp_path, monkeypatch, code, existing_failure
):
    import gzip
    from importlib import import_module

    import duckdb
    from openhound.core.collect import Collector
    from openhound.core.progress import Progress

    from openhound_aws.lookup import AWSLookup
    from openhound_aws.main import app
    from openhound_aws.resources.s3 import s3_account_public_access_blocks

    class S3Control:
        def get_public_access_block(self, **kwargs):
            if kwargs["AccountId"] != ACCOUNT or code is None:
                return {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
            if code == "transport":
                raise EndpointConnectionError(endpoint_url="https://aws.invalid")
            raise ClientError({"Error": {"Code": code}}, "GetPublicAccessBlock")

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(
            region_name="us-east-1", client=lambda *a, **kw: S3Control()
        ),
    )
    own_errors = (
        [
            {
                "resource_arn": f"arn:aws:iam::{ACCOUNT}:root",
                "operation": "organizations:ListAccounts",
                "attribute": "organization_account_name",
                "error_code": "AccessDeniedException",
            }
        ]
        if existing_failure
        else []
    )
    account = Account(
        AccountId=ACCOUNT,
        CollectionPartial=existing_failure,
        CollectionErrors=json.dumps(own_errors),
        UnknownAttributes=["organization_account_name"] if existing_failure else [],
    )
    other_id = "210987654321"
    other_ctx = SimpleNamespace(**{**vars(ctx), "account_id": other_id})
    accounts = dlt.resource([account, Account(AccountId=other_id)], name="accounts")
    source = dlt.source(
        lambda: (
            accounts,
            accounts
            | s3_account_public_access_blocks({ACCOUNT: ctx, other_id: other_ctx}),
        ),
        name="aws",
        max_table_nesting=0,
    )()
    # Preprocessing/conversion can disable compression in DLT global config.
    monkeypatch.setenv("DATA_WRITER__DISABLE_COMPRESSION", "false")
    output = tmp_path / "raw"
    result = Collector("account_read_failure", output, progress=Progress.log).run(
        source
    )
    assert not result.has_failed_jobs
    records = []
    for path in output.rglob("*.jsonl.gz"):
        if "accounts" in path.parts:
            with gzip.open(path, "rt") as stream:
                records.extend(json.loads(line) for line in stream)
    assert len(records) == 2
    import_module("openhound_aws.source")
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    lookup_path = tmp_path / "lookup.duckdb"
    app.preprocessor(
        input_path=output / "account_read_failure",
        output_file=lookup_path,
        progress=Progress.log,
    )
    with duckdb.connect(str(lookup_path), read_only=True) as con:
        lookup = AWSLookup(con)
        failed = code in ("AccessDenied", "transport")
        for record in records:
            restored = Account.model_validate(record)
            restored._lookup = lookup
            properties = restored.as_node.properties
            if restored.account_id == other_id:
                assert not properties.collection_partial
                assert properties.unknown_attributes == []
                assert json.loads(properties.collection_errors) == []
                continue
            expected_errors = own_errors + (
                [
                    {
                        "resource_arn": f"arn:aws:iam::{ACCOUNT}:root",
                        "operation": "s3control:GetPublicAccessBlock",
                        "attribute": "public_access_block",
                        "error_code": "EndpointConnectionError"
                        if code == "transport"
                        else code,
                    }
                ]
                if failed
                else []
            )
            assert properties.collection_partial is (failed or existing_failure)
            expected_unknown = ["organization_account_name"] if existing_failure else []
            if failed:
                expected_unknown.append("public_access_block")
            assert properties.unknown_attributes == expected_unknown
            assert json.loads(properties.collection_errors) == expected_errors
            assert (
                json.loads(restored.as_node.properties.collection_errors)
                == expected_errors
            )
            assert json.loads(restored.collection_errors) == own_errors


class KmsClient:
    """One key denies DescribeKey; the other is readable."""

    DENIED = "arn:aws:kms:us-east-1:123456789012:key/denied"
    READABLE = "arn:aws:kms:us-east-1:123456789012:key/readable"

    def get_paginator(self, operation):
        if operation == "list_keys":
            pages = [
                {
                    "Keys": [
                        {"KeyId": "denied", "KeyArn": self.DENIED},
                        {"KeyId": "readable", "KeyArn": self.READABLE},
                    ]
                }
            ]
        else:
            pages = [{"Aliases": [], "Grants": []}]
        return SimpleNamespace(paginate=lambda **kwargs: pages)

    def describe_key(self, KeyId):
        if KeyId == "denied":
            raise ClientError(
                {
                    "Error": {"Code": "AccessDeniedException"},
                    "ResponseMetadata": {"HTTPStatusCode": 400},
                },
                "DescribeKey",
            )
        return {"KeyMetadata": {"KeyId": KeyId, "Arn": self.READABLE}}

    def list_resource_tags(self, **kwargs):
        return {"Tags": []}

    def get_key_policy(self, **kwargs):
        return {"Policy": json.dumps({"Version": "2012-10-17", "Statement": []})}

    def get_key_rotation_status(self, **kwargs):
        return {"KeyRotationEnabled": False}


def test_kms_key_denied_describe_keeps_the_region_and_marks_that_key_unknown():
    """An undescribable key must not abort the region's whole key enumeration.

    Keys owned by another team, or orphans pending deletion after a stack was replaced,
    routinely deny DescribeKey to a least-privilege collector identity.
    """
    from openhound_aws.resources.kms import kms_keys

    client = KmsClient()
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT,
            "endpoint_url": None,
            "session": SimpleNamespace(client=lambda service_name, **kwargs: client),
        },
    )()
    regions = dlt.resource(
        [AWSRegion.model_validate({"AccountId": ACCOUNT, "RegionName": "us-east-1"})],
        name="regions",
    )
    records = list(regions | kms_keys({ACCOUNT: context}))
    by_arn = {record.arn: record for record in records}
    assert set(by_arn) == {KmsClient.DENIED, KmsClient.READABLE}
    denied = by_arn[KmsClient.DENIED].as_node.properties
    assert denied.collection_partial is True
    assert denied.unknown_attributes == ["key_metadata"]
    assert json.loads(denied.collection_errors)[0]["operation"] == "kms:DescribeKey"
    assert by_arn[KmsClient.READABLE].as_node.properties.collection_partial is not True


@pytest.mark.parametrize(
    "code", ["AccessDenied", "NoSuchBucket", "SlowDown", "transport"]
)
def test_s3_location_failure_preserves_bucket_and_siblings(code):
    class S3(FakeS3):
        def list_buckets(self):
            return {"Buckets": [{"Name": "denied"}, {"Name": "readable"}]}

        def get_bucket_location(self, Bucket):
            if Bucket == "denied":
                if code == "transport":
                    raise EndpointConnectionError(endpoint_url="https://aws.invalid")
                raise ClientError({"Error": {"Code": code}}, "GetBucketLocation")
            return {"LocationConstraint": "EU"}

    client = S3(tag_error="NoSuchTagSet")
    ctx = SimpleNamespace(
        account_id=ACCOUNT, endpoint_url=None, session=FakeSession(client)
    )
    accounts = dlt.resource([Account(AccountId=ACCOUNT)], name="location_accounts")
    rows = list(accounts | s3_buckets({ACCOUNT: ctx}, _bucket_policy()))
    by_name = {row.bucket.name: row for row in rows}
    assert set(by_name) == {"denied", "readable"}
    denied = by_name["denied"]
    assert denied.region is None
    assert denied.as_node.properties.collection_partial
    assert denied.unknown_attributes == ["region"]
    assert json.loads(denied.collection_errors) == [
        {
            "resource_arn": "arn:aws:s3:::denied",
            "operation": "s3:GetBucketLocation",
            "attribute": "region",
            "error_code": "EndpointConnectionError" if code == "transport" else code,
        }
    ]
    assert by_name["readable"].region == "eu-west-1"
    assert not by_name["readable"].collection_partial


def eks_context(client):
    return SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(
            region_name="us-east-1", client=lambda *a, **kw: client
        ),
    )


def read_failure(code, operation):
    if code == "transport":
        return ReadTimeoutError(endpoint_url="https://aws.invalid")
    return ClientError({"Error": {"Code": code}}, operation)


@pytest.mark.parametrize(
    "code",
    [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "ThrottlingException",
        "transport",
    ],
)
def test_eks_cluster_detail_failure_preserves_listed_identity_and_siblings(code):
    from openhound_aws.models import EKSCluster
    from openhound_aws.resources.common import resource_identity
    from openhound_aws.resources.eks import eks

    class EKS:
        def get_paginator(self, operation):
            return SimpleNamespace(
                paginate=lambda: [{"clusters": ["denied", "readable"]}]
            )

        def describe_cluster(self, name):
            if name == "denied":
                raise read_failure(code, "DescribeCluster")
            return {
                "cluster": {
                    "name": name,
                    "arn": f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{name}",
                }
            }

    ctx = eks_context(EKS())
    accounts = dlt.resource([Account(AccountId=ACCOUNT)], name="eks_accounts")
    rows = list(accounts | eks({ACCOUNT: ctx}))
    by_name = {row.name: row for row in rows}
    assert set(by_name) == {"denied", "readable"}
    denied = by_name["denied"]
    assert denied.collection_partial and denied.unknown_attributes == [
        "cluster_details"
    ]
    assert denied.account_id == ACCOUNT and denied.region == "us-east-1"
    assert denied.arn is None and denied.as_node is None
    assert list(denied.edges) == []
    assert EKSCluster.model_validate_json(denied.model_dump_json()).collection_partial
    identities = list(
        dlt.resource(rows, name="clusters")
        | resource_identity(resource_type="eks:cluster")
    )
    assert len(identities) == 1
    error = json.loads(denied.collection_errors)[0]
    assert error == {
        "resource_arn": "denied",
        "operation": "eks:DescribeCluster",
        "attribute": "cluster_details",
        "error_code": "ReadTimeoutError" if code == "transport" else code,
    }
    assert not by_name["readable"].as_node.properties.collection_partial


def known_cluster():
    from openhound_aws.models import EKSCluster

    return EKSCluster(
        name="cluster",
        arn=f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/cluster",
        accountId=ACCOUNT,
        region="us-east-1",
    )


@pytest.mark.parametrize(
    "operation,attribute",
    [
        ("DescribeAccessEntry", "access_entry_details"),
        ("ListAssociatedAccessPolicies", "policies"),
    ],
)
@pytest.mark.parametrize(
    "code",
    [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "ThrottlingException",
        "transport",
    ],
)
def test_eks_access_entry_failed_read_preserves_other_reads_and_siblings(
    operation, attribute, code
):
    from openhound_aws.resources.eks import eks_cluster_access_entries

    denied = f"arn:aws:iam::{ACCOUNT}:role/denied"
    readable = f"arn:aws:iam::{ACCOUNT}:role/readable"

    class EKS:
        def list_access_entries(self, **kwargs):
            return {"accessEntries": [denied, readable]}

        def describe_access_entry(self, principalArn, **kwargs):
            if principalArn == denied and operation == "DescribeAccessEntry":
                raise read_failure(code, operation)
            return {
                "accessEntry": {
                    "principalArn": principalArn,
                    "clusterName": "cluster",
                    "accessEntryArn": "provider-arn",
                    "kubernetesGroups": ["developers"],
                    "username": "user",
                }
            }

        def list_associated_access_policies(self, principalArn, **kwargs):
            if principalArn == denied and operation == "ListAssociatedAccessPolicies":
                raise read_failure(code, operation)
            return {
                "associatedAccessPolicies": [
                    {
                        "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
                        "accessScope": {"type": "cluster", "namespaces": []},
                    }
                ]
            }

    clusters = dlt.resource([known_cluster()], name="access_clusters")
    rows = list(clusters | eks_cluster_access_entries({ACCOUNT: eks_context(EKS())}))
    by_principal = {row.principal_arn: row for row in rows}
    assert set(by_principal) == {denied, readable}
    row = by_principal[denied]
    assert row.collection_partial and row.unknown_attributes == [attribute]
    assert row.cluster_name == "cluster" and row.account_id == ACCOUNT
    assert json.loads(row.collection_errors) == [
        {
            "resource_arn": denied,
            "operation": f"eks:{operation}",
            "attribute": attribute,
            "error_code": "ReadTimeoutError" if code == "transport" else code,
        }
    ]
    assert type(row).model_validate_json(row.model_dump_json()).unknown_attributes == [
        attribute
    ]
    if operation == "DescribeAccessEntry":
        assert row.policies and row.username is None
    else:
        assert row.username == "user" and row.kubernetes_groups == ["developers"]
        assert not row.policies
    assert not by_principal[readable].collection_partial


@pytest.mark.parametrize(
    "code",
    [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "ThrottlingException",
        "transport",
    ],
)
def test_eks_nodegroup_detail_failure_keeps_name_without_inventing_native_arn(code):
    from openhound_aws.resources.eks import eks_node_groups

    class EKS:
        def get_paginator(self, operation):
            return SimpleNamespace(
                paginate=lambda **kw: [{"nodegroups": ["denied", "readable"]}]
            )

        def describe_nodegroup(self, nodegroupName, **kwargs):
            if nodegroupName == "denied":
                raise read_failure(code, "DescribeNodegroup")
            return {
                "nodegroup": {
                    "nodegroupName": nodegroupName,
                    "nodegroupArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:nodegroup/cluster/readable/native-id",
                }
            }

    clusters = dlt.resource([known_cluster()], name="nodegroup_clusters")
    rows = list(clusters | eks_node_groups({ACCOUNT: eks_context(EKS())}))
    by_name = {row.nodegroup_name: row for row in rows}
    assert set(by_name) == {"denied", "readable"}
    row = by_name["denied"]
    assert row.collection_partial and row.unknown_attributes == ["nodegroup_details"]
    assert row.nodegroup_arn is None and row.as_node is None
    assert row.cluster_name == "cluster" and row.cluster_arn == known_cluster().arn
    assert row.region == "us-east-1" and row.account_id == ACCOUNT
    assert list(row.edges) == []
    assert type(row).model_validate_json(row.model_dump_json()).collection_partial
    assert json.loads(row.collection_errors) == [
        {
            "resource_arn": "cluster/denied",
            "operation": "eks:DescribeNodegroup",
            "attribute": "nodegroup_details",
            "error_code": "ReadTimeoutError" if code == "transport" else code,
        }
    ]
    assert not by_name["readable"].as_node.properties.collection_partial


@pytest.mark.parametrize(
    "code",
    [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "ThrottlingException",
        "transport",
    ],
)
def test_eks_pod_identity_detail_failure_preserves_list_metadata_and_siblings(code):
    from openhound_aws.resources.eks import eks_pod_identity_associations

    class EKS:
        def list_pod_identity_associations(self, **kwargs):
            return {
                "associations": [
                    {
                        "associationId": name,
                        "associationArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:podidentityassociation/cluster/{name}",
                        "namespace": "app",
                        "serviceAccount": "service",
                    }
                    for name in ["denied", "readable"]
                ]
            }

        def describe_pod_identity_association(self, associationId, **kwargs):
            if associationId == "denied":
                raise read_failure(code, "DescribePodIdentityAssociation")
            return {
                "association": {
                    "associationId": associationId,
                    "associationArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:podidentityassociation/cluster/{associationId}",
                    "namespace": "app",
                    "serviceAccount": "service",
                    "roleArn": f"arn:aws:iam::{ACCOUNT}:role/app",
                }
            }

    clusters = dlt.resource([known_cluster()], name="pod_clusters")
    rows = list(clusters | eks_pod_identity_associations({ACCOUNT: eks_context(EKS())}))
    by_id = {row.association_id: row for row in rows}
    assert set(by_id) == {"denied", "readable"}
    row = by_id["denied"]
    assert row.collection_partial and row.unknown_attributes == ["association_details"]
    assert row.namespace == "app" and row.service_account == "service"
    assert row.cluster_arn == known_cluster().arn and row.role_arn is None
    assert list(row.edges) == []
    assert type(row).model_validate_json(row.model_dump_json()).collection_partial
    assert json.loads(row.collection_errors) == [
        {
            "resource_arn": row.association_arn,
            "operation": "eks:DescribePodIdentityAssociation",
            "attribute": "association_details",
            "error_code": "ReadTimeoutError" if code == "transport" else code,
        }
    ]
    assert not by_id["readable"].collection_partial
    assert len(list(by_id["readable"].edges)) == 1


@pytest.mark.parametrize(
    "code",
    ["StackSetNotFoundException", "AccessDenied", "ThrottlingException", "transport"],
)
def test_stackset_disappearance_is_partial_and_siblings_survive(code):
    from openhound_aws.resources.cloudformation import cloudformation_stack_sets

    class CF:
        def get_paginator(self, operation):
            return SimpleNamespace(
                paginate=lambda **kw: [
                    {
                        "Summaries": [
                            {"StackSetName": name, "StackSetId": f"{name}:native-id"}
                            for name in ["denied", "readable"]
                        ]
                    }
                ]
            )

        def describe_stack_set(self, StackSetName):
            if StackSetName == "denied":
                raise read_failure(code, "DescribeStackSet")
            return {
                "StackSet": {
                    "StackSetName": StackSetName,
                    "StackSetId": "readable:native-id",
                    "StackSetARN": f"arn:aws:cloudformation:us-east-1:{ACCOUNT}:stackset/readable:native-id",
                }
            }

    regions = dlt.resource(
        [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")], name="stackset_regions"
    )
    rows = list(regions | cloudformation_stack_sets({ACCOUNT: eks_context(CF())}))
    by_name = {row.stack_set.stack_set_name: row for row in rows}
    assert set(by_name) == {"denied", "readable"}
    row = by_name["denied"]
    assert row.as_node.properties.collection_partial
    assert row.unknown_attributes == ["stack_set_details"]
    assert json.loads(row.collection_errors) == [
        {
            "resource_arn": row.arn,
            "operation": "cloudformation:DescribeStackSet",
            "attribute": "stack_set_details",
            "error_code": "ReadTimeoutError" if code == "transport" else code,
        }
    ]
    assert not by_name["readable"].collection_partial


def test_s3_unknown_region_and_multiple_failures_survive_downstream_collection():
    from openhound_aws.models import S3Bucket
    from openhound_aws.resources.s3 import s3_objects

    class S3(FakeS3):
        def get_bucket_location(self, **kwargs):
            raise read_failure("AccessDenied", "GetBucketLocation")

        def get_paginator(self, operation):
            assert operation == "list_objects_v2"
            return SimpleNamespace(
                paginate=lambda **kw: [{"Contents": [{"Key": "app.txt"}]}]
            )

    client = S3(tag_error="AccessDenied")
    ctx = SimpleNamespace(
        account_id=ACCOUNT, endpoint_url=None, session=FakeSession(client)
    )
    bucket = collect_bucket(client)
    assert bucket.unknown_attributes == ["region", "tags"]
    assert len(json.loads(bucket.collection_errors)) == 2
    restored = S3Bucket.model_validate_json(bucket.model_dump_json(by_alias=True))
    assert restored.as_node.properties.unknown_attributes == ["region", "tags"]
    buckets = dlt.resource([restored], name="unknown_region_buckets")
    rows = list(
        buckets
        | s3_objects(
            {ACCOUNT: ctx},
            _bucket_policy(
                {"match_bucket": ".*", "match_object": ".*", "include": True}
            ),
        )
    )
    assert len(rows) == 1
    assert rows[0].as_node.properties.region is None
