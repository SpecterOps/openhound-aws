"""Offline CLI/DLT integration for partial AWS permissions."""

import gzip
import importlib
import json
import logging
from types import SimpleNamespace

import dlt
import pytest
from botocore.exceptions import ClientError
from openhound.main import app
from test_collection_read_errors import LambdaClient
from typer.testing import CliRunner

import openhound_aws.source as source_module
from openhound_aws.auth import AWSAuth
from openhound_aws.models import AWSRegion
from openhound_aws.resources.ec2 import ec2_instances
from openhound_aws.resources.lambda_function import lambda_functions

ACCOUNT = "123456789012"


def denied(operation, code="AccessDenied"):
    return ClientError(
        {
            "Error": {"Code": code, "Message": "provider-secret"},
            "ResponseMetadata": {"HTTPStatusCode": 403},
        },
        operation,
    )


@pytest.mark.parametrize(
    "code", ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation"]
)
def test_cli_collection_continues_and_summarizes_permissions(
    code, monkeypatch, tmp_path, caplog
):
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setenv("SCHEMA__NAMING", "snake_case")
    monkeypatch.setenv("DATA_WRITER__DISABLE_COMPRESSION", "false")
    failing = True

    class EC2:
        def __init__(self, region):
            self.region = region

        def get_paginator(self, operation):
            def pages():
                yield {"Reservations": [{"Instances": [{"InstanceId": "i-kept"}]}]}
                if failing and self.region == "us-east-1":
                    raise denied("DescribeInstances", code)

            return SimpleNamespace(paginate=pages)

    def client(service, **kwargs):
        if service == "ec2":
            return EC2(kwargs["region_name"])
        fixture = LambdaClient(
            "AccessDenied" if failing else "ResourceNotFoundException"
        )
        arn = f"arn:aws:lambda:{kwargs['region_name']}:{ACCOUNT}:function:example"
        fixture.get_paginator = lambda operation: SimpleNamespace(
            paginate=lambda: [
                {"Functions": [{"FunctionName": "example", "FunctionArn": arn}]}
            ]
        )
        return fixture

    def source(**kwargs):
        auth = AWSAuth(tmp_path / "unused")
        auth._loaded = True
        auth._contexts[ACCOUNT] = SimpleNamespace(
            account_id=ACCOUNT,
            session=SimpleNamespace(client=client),
            endpoint_url=None,
        )
        kwargs["on_authenticated"](auth)
        regions = dlt.resource(
            [
                AWSRegion(AccountId=ACCOUNT, RegionName=r)
                for r in ("us-east-1", "us-west-2")
            ],
            name="permission_regions",
        )
        return dlt.source(
            lambda: (regions | ec2_instances(auth), regions | lambda_functions(auth)),
            name="aws",
        )()

    monkeypatch.setattr(source_module, "source", source)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path / "first")])
    assert result.exit_code == 0, caplog.text
    records = []
    for path in (tmp_path / "first").rglob("*.jsonl.gz"):
        if "ec2_instances" in path.parts:
            with gzip.open(path, "rt") as stream:
                records.extend(json.loads(line) for line in stream)
    assert {row["region"] for row in records} == {"us-east-1", "us-west-2"}
    assert "AWS failed collection calls:" in caplog.text
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "ec2:DescribeInstances" in summary
    assert "lambda:GetPolicy" in summary
    assert ACCOUNT in summary and "us-east-1" in summary and "us-west-2" in summary
    assert caplog.text.index("AWS collection completed") < caplog.text.index(
        "AWS failed collection calls:"
    )
    assert "provider-secret" not in caplog.text + result.output
    assert all(
        r.levelno == logging.INFO
        for r in caplog.records
        if "collection is partial" in r.message
    )

    failing = False
    caplog.clear()
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path / "second")])
    assert result.exit_code == 0, caplog.text
    assert "ec2:DescribeInstances" not in caplog.text
    assert "lambda:GetPolicy" not in caplog.text
    assert "AWS failed collection calls:" not in caplog.text


@pytest.mark.parametrize("phase", ["client", "pagination", "later_page"])
@pytest.mark.parametrize(
    "module,name",
    [
        ("account", "regions"),
        ("ec2", "ec2_instances"),
        ("iam", "gaad"),
        ("iam", "saml_providers"),
        ("iam", "oidc_providers"),
        ("eks", "eks"),
        ("eks", "eks_cluster_access_entries"),
        ("eks", "eks_node_groups"),
        ("eks", "eks_pod_identity_associations"),
        ("s3", "s3_buckets"),
        ("s3", "s3_objects"),
        ("kms", "kms_keys"),
        ("ssm", "ssm_parameters"),
        ("ssm", "ssm_managed_instances"),
        ("lambda_function", "lambda_functions"),
        ("cloudformation", "cloudformation_stacks"),
        ("cloudformation", "cloudformation_stack_resources"),
        ("cloudformation", "cloudformation_stack_sets"),
        ("resource_explorer", "resources"),
    ],
)
def test_inventory_denial_is_scoped_to_input(module, name, phase, caplog):
    from openhound_aws.auth import BucketPolicyConfiguration

    calls = []

    class Client:
        def __getattr__(self, operation):
            def call(*args, **kwargs):
                if operation == "list_views":
                    return {"Views": ["view"]}
                if operation == "get_paginator":
                    return self
                if operation == "paginate":
                    return pages()
                raise denied(operation)

            return call

    def pages():
        if phase == "later_page":
            yield {}
        raise denied("Inventory")

    def client(*args, **kwargs):
        calls.append(args[0])
        if phase == "client":
            raise denied("CreateClient")
        return Client()

    class Row:
        account_id = ACCOUNT
        region_name = region = "us-east-1"
        arn = f"arn:aws:s3:::{ACCOUNT}-bucket"
        name = "fixture"
        bucket = SimpleNamespace(name="fixture")
        stack = SimpleNamespace(stack_id="stack-id", stack_name="fixture")

        def model_dump(self, **kwargs):
            return {"name": "fixture", "region": self.region, "accountId": ACCOUNT}

    row = Row()
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=client, region_name="us-east-1"),
    )
    resource = getattr(
        importlib.import_module("openhound_aws.resources." + module), name
    )
    args = [{ACCOUNT: ctx}]
    if name in ("s3_buckets", "s3_objects"):
        args.append(
            BucketPolicyConfiguration(
                include=True,
                rule=[{"match_bucket": ".*", "match_object": ".*", "include": True}],
            )
        )
    with caplog.at_level(logging.INFO):
        rows = list(dlt.resource([row, row], name="denied_inputs") | resource(*args))
        assert len(rows) == (2 if name == "gaad" and phase == "later_page" else 0)
    assert len(calls) >= 2
    assert "AccessDenied" in caplog.text
    assert "provider-secret" not in caplog.text


@pytest.mark.parametrize(
    "code",
    ["ThrottlingException", "InternalError", "Unknown403", "OperationNotPermitted"],
)
def test_non_permission_inventory_errors_continue(code, caplog):
    caplog.set_level(logging.INFO)

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(
            client=lambda *a, **k: (_ for _ in ()).throw(
                denied("DescribeInstances", code)
            )
        ),
    )
    assert (
        list(
            dlt.resource(
                [AWSRegion(AccountId=ACCOUNT, RegionName="us-east-1")],
                name="ordinary_error_input",
            )
            | ec2_instances({ACCOUNT: ctx})
        )
        == []
    )
    assert code in caplog.text
    assert "provider-secret" not in caplog.text


def test_organization_denied_subtree_keeps_other_children(caplog):
    from openhound_aws.models import Organization
    from openhound_aws.resources.organizations import organization_relationships

    class Client:
        def get_paginator(self, operation):
            def pages(**kwargs):
                if operation == "list_accounts":
                    yield {"Accounts": []}
                elif kwargs["ChildType"] == "ORGANIZATIONAL_UNIT":
                    raise denied("ListChildren")
                else:
                    yield {"Children": [{"Id": ACCOUNT, "Type": "ACCOUNT"}]}

            return SimpleNamespace(paginate=pages)

    organization = Organization.model_validate(
        {
            "AccountId": ACCOUNT,
            "Organization": {
                "Id": "o-example",
                "Arn": f"arn:aws:organizations::{ACCOUNT}:organization/o-example",
                "FeatureSet": "ALL",
            },
            "Roots": [{"Id": "r-root"}],
        }
    )
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **k: Client()),
    )
    auth = SimpleNamespace(organization_ctx=ctx)
    with caplog.at_level(logging.INFO):
        rows = list(
            dlt.resource([organization], name="organization_input")
            | organization_relationships(auth)
        )
    assert len(rows) == 1
    assert rows[0]["ChildId"] == ACCOUNT
    assert "ListChildren" in caplog.text and "r-root" in caplog.text


def test_deferred_denial_is_in_collection_summary(tmp_path, caplog):
    from openhound_aws.models import Account
    from openhound_aws.resources.eks import eks

    calls = 0

    def client(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls > 1:
            raise denied("AssumeRole")
        return SimpleNamespace(
            get_paginator=lambda operation: SimpleNamespace(
                paginate=lambda: [{"clusters": ["inaccessible-cluster"]}]
            )
        )

    auth = AWSAuth(tmp_path / "unused")
    auth._loaded = True
    auth._contexts[ACCOUNT] = SimpleNamespace(
        account_id=ACCOUNT, endpoint_url=None, session=SimpleNamespace(client=client)
    )
    with caplog.at_level(logging.INFO):
        assert (
            list(
                dlt.resource([Account(AccountId=ACCOUNT)], name="deferred_account")
                | eks(auth)
            )
            == []
        )
        auth.log_summary()
    assert "AWS failed collection calls:" in caplog.text
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "sts:AssumeRole" in summary
    assert ACCOUNT in summary
    assert "inaccessible-cluster" in summary
    assert "provider-secret" not in caplog.text


@pytest.mark.parametrize(
    "name,operation",
    [
        ("organizations", "DescribeOrganization"),
        ("service_control_policies", "ListPolicies"),
        ("resource_control_policies", "ListPolicies"),
    ],
)
def test_organization_inventory_denials_are_summarized_once(
    name, operation, tmp_path, caplog
):
    resources = importlib.import_module("openhound_aws.resources.organizations")

    def fail(*args, **kwargs):
        raise denied(operation)

    client = SimpleNamespace(
        describe_organization=fail,
        get_paginator=lambda name: SimpleNamespace(paginate=fail),
    )
    auth = AWSAuth(tmp_path / "unused")
    auth._loaded = True
    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **k: client),
    )
    auth._management_ctx = ctx
    auth._contexts[ACCOUNT] = ctx
    with caplog.at_level(logging.INFO):
        assert list(getattr(resources, name)(auth)) == []
        auth.log_summary()
    assert "AWS failed collection calls:" in caplog.text
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert f"organizations:{operation}" in summary
    assert "count=1" in summary and "count=2" not in summary


def test_s3_denied_bucket_client_preserves_identity_and_sibling(caplog):
    from test_deferred_resources import FakeS3, _bucket_policy

    from openhound_aws.models import Account
    from openhound_aws.resources.s3 import s3_buckets

    class S3(FakeS3):
        def list_buckets(self):
            return {"Buckets": [{"Name": "denied"}, {"Name": "readable"}]}

        def get_bucket_location(self, Bucket):
            return {
                "LocationConstraint": "us-east-1" if Bucket == "denied" else "eu-west-1"
            }

    s3 = S3(tag_error="NoSuchTagSet")

    def client(*args, **kwargs):
        if kwargs.get("region_name") == "us-east-1":
            raise denied("AssumeRole")
        return s3

    ctx = SimpleNamespace(
        account_id=ACCOUNT, endpoint_url=None, session=SimpleNamespace(client=client)
    )
    with caplog.at_level(logging.INFO):
        rows = list(
            dlt.resource([Account(AccountId=ACCOUNT)], name="bucket_accounts")
            | s3_buckets({ACCOUNT: ctx}, _bucket_policy())
        )
    by_name = {row.bucket.name: row for row in rows}
    assert set(by_name) == {"denied", "readable"}
    assert by_name["denied"].collection_partial
    assert "bucket_details" in by_name["denied"].unknown_attributes
    assert by_name["denied"].has_bucket_policy is None
    assert not by_name["readable"].collection_partial


@pytest.mark.parametrize(
    "attribute,operation", [("roots", "ListRoots"), ("child_name", "ListAccounts")]
)
def test_organization_read_denials_preserve_known_rows(attribute, operation, caplog):
    from test_organization_structure import _organization

    resources = importlib.import_module("openhound_aws.resources.organizations")
    organization = _organization()

    class Client:
        def describe_organization(self):
            return {"Organization": organization.organization.model_dump(by_alias=True)}

        def list_roots(self):
            raise denied("ListRoots")

        def get_paginator(self, name):
            def pages(**kwargs):
                if name == "list_accounts":
                    raise denied("ListAccounts")
                yield {"Children": [{"Id": ACCOUNT, "Type": "ACCOUNT"}]}

            return SimpleNamespace(paginate=pages)

    ctx = SimpleNamespace(
        account_id=ACCOUNT,
        endpoint_url=None,
        session=SimpleNamespace(client=lambda *a, **k: Client()),
    )
    auth = SimpleNamespace(organization_ctx=ctx)
    resource = (
        resources.organizations(auth)
        if attribute == "roots"
        else (
            dlt.resource([organization], name="org_read_input")
            | resources.organization_relationships(auth)
        )
    )
    with caplog.at_level(logging.INFO):
        rows = list(resource)
    assert rows
    row = (
        rows[0].model_dump(by_alias=True) if hasattr(rows[0], "model_dump") else rows[0]
    )
    assert row["CollectionPartial"]
    assert row["UnknownAttributes"] == [attribute]
    assert operation in caplog.text
