import gzip
import json
import logging
from dataclasses import asdict
from datetime import UTC, datetime

import dlt
import pytest
import saml_fixtures
from botocore.exceptions import ClientError
from openhound.core.collect import Collector
from openhound.core.progress import Progress

from openhound_aws.graph import AWS_SOURCE_KIND
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models.account import Account
from openhound_aws.models.oidc_provider import OIDCProvider
from openhound_aws.models.saml_provider import SAMLProvider
from openhound_aws.resources.iam import oidc_providers, saml_providers

ACCOUNT_ID = "123456789012"
SAML_ARN = f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/CorpSSO"
SAML_METADATA = saml_fixtures.metadata("https://idp.example.test/Σ")
OIDC_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
)


class EmptyPermissionLookup:
    pass


def _client_error(code: str = "AccessDenied") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": "denied"}},
        "TestOperation",
    )


class FakeSession:
    def __init__(self, iam):
        self.iam = iam

    def client(self, service_name: str, **kwargs):
        assert service_name == "iam"
        return self.iam


class FakeIAM:
    def __init__(self):
        self.saml_list_response = {"SAMLProviderList": []}
        self.oidc_list_response = {"OpenIDConnectProviderList": []}
        self.saml_details = {}
        self.oidc_details = {}
        self.saml_list_error = None
        self.oidc_list_error = None
        self.saml_get_error = None
        self.oidc_get_error = None

    def list_saml_providers(self):
        if self.saml_list_error:
            raise self.saml_list_error
        return self.saml_list_response

    def get_saml_provider(self, SAMLProviderArn: str):
        if self.saml_get_error:
            raise self.saml_get_error
        return self.saml_details[SAMLProviderArn]

    def list_open_id_connect_providers(self):
        if self.oidc_list_error:
            raise self.oidc_list_error
        return self.oidc_list_response

    def get_open_id_connect_provider(self, OpenIDConnectProviderArn: str):
        if self.oidc_get_error:
            raise self.oidc_get_error
        return self.oidc_details[OpenIDConnectProviderArn]


def _account() -> Account:
    return Account.model_validate({"AccountId": ACCOUNT_ID})


def _auth(iam: FakeIAM):
    context = type(
        "Context",
        (),
        {
            "account_id": ACCOUNT_ID,
            "endpoint_url": None,
            "session": FakeSession(iam),
        },
    )()
    return {ACCOUNT_ID: context}


def _rows(transformer, iam: FakeIAM) -> list[dict]:
    account_resource = dlt.resource([_account()], name="test_provider_accounts")
    return list(account_resource | transformer(_auth(iam)))


def test_saml_provider_emits_saml_node_and_contains_edge() -> None:
    provider = SAMLProvider.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Arn": SAML_ARN,
            "Name": "CorpSSO",
            "CreateDate": datetime(2024, 1, 1, tzinfo=UTC),
            "ValidUntil": datetime(2025, 1, 1, tzinfo=UTC),
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    provider._lookup = EmptyPermissionLookup()

    node = provider.as_node
    edges = list(provider.edges)

    assert node.kinds == [nk.SAML_PROVIDER, AWS_SOURCE_KIND]
    assert node.properties.arn == SAML_ARN
    assert node.properties.provider_name == "CorpSSO"
    assert node.properties.create_date == "2024-01-01T00:00:00+00:00"
    assert node.properties.valid_until == "2025-01-01T00:00:00+00:00"
    assert edges[0].kind == ek.CONTAINS
    assert edges[0].end.value == node.id


def test_oidc_provider_emits_oidc_node_and_contains_edge() -> None:
    provider = OIDCProvider.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Arn": OIDC_ARN,
            "Url": "token.actions.githubusercontent.com",
            "ClientIDList": ["sts.amazonaws.com"],
            "ThumbprintList": ["abcdef"],
            "CreateDate": datetime(2024, 1, 1, tzinfo=UTC),
        }
    )
    provider._lookup = EmptyPermissionLookup()

    node = provider.as_node
    edges = list(provider.edges)

    assert node.kinds == [nk.OIDC_PROVIDER, AWS_SOURCE_KIND]
    assert node.properties.arn == OIDC_ARN
    assert node.properties.create_date == "2024-01-01T00:00:00+00:00"
    assert node.properties.url == "token.actions.githubusercontent.com"
    assert node.properties.client_id_list == ["sts.amazonaws.com"]
    assert node.properties.thumbprint_list == ["abcdef"]
    assert edges[0].kind == ek.CONTAINS
    assert edges[0].end.value == node.id


def test_saml_provider_collection_enriches_listed_provider() -> None:
    iam = FakeIAM()
    iam.saml_list_response = {
        "SAMLProviderList": [
            {
                "Arn": SAML_ARN,
                "CreateDate": datetime(2024, 1, 1, tzinfo=UTC),
                "ValidUntil": datetime(2025, 1, 1, tzinfo=UTC),
            }
        ]
    }
    iam.saml_details = {
        SAML_ARN: {
            "CreateDate": datetime(2024, 1, 2, tzinfo=UTC),
            "ValidUntil": datetime(2025, 1, 1, tzinfo=UTC),
            "SAMLMetadataDocument": SAML_METADATA,
            "AssertionEncryptionMode": "Required",
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    }

    rows = _rows(saml_providers, iam)

    assert len(rows) == 1
    assert rows[0].account_id == ACCOUNT_ID
    assert rows[0].arn == SAML_ARN
    assert rows[0].create_date == datetime(2024, 1, 1, tzinfo=UTC)
    assert rows[0].valid_until == datetime(2025, 1, 1, tzinfo=UTC)
    assert rows[0].tags_flat == ["env=prod"]
    assert rows[0].saml_metadata_document == SAML_METADATA
    assert rows[0].assertion_encryption_mode == "Required"


def test_oidc_provider_collection_enriches_listed_provider() -> None:
    iam = FakeIAM()
    iam.oidc_list_response = {"OpenIDConnectProviderList": [{"Arn": OIDC_ARN}]}
    iam.oidc_details = {
        OIDC_ARN: {
            "Url": "token.actions.githubusercontent.com",
            "ClientIDList": ["sts.amazonaws.com"],
            "ThumbprintList": ["abcdef"],
            "CreateDate": datetime(2024, 1, 1, tzinfo=UTC),
        }
    }

    rows = _rows(oidc_providers, iam)

    assert len(rows) == 1
    assert rows[0].account_id == ACCOUNT_ID
    assert rows[0].arn == OIDC_ARN
    assert rows[0].provider_url == "token.actions.githubusercontent.com"
    assert rows[0].client_id_list == ["sts.amazonaws.com"]
    assert rows[0].thumbprint_list == ["abcdef"]
    assert rows[0].create_date == datetime(2024, 1, 1, tzinfo=UTC)


def test_provider_collection_keeps_listed_arn_when_detail_fetch_fails() -> None:
    iam = FakeIAM()
    iam.saml_list_response = {"SAMLProviderList": [{"Arn": SAML_ARN}]}
    iam.saml_get_error = _client_error()

    rows = _rows(saml_providers, iam)

    assert len(rows) == 1
    assert rows[0].arn == SAML_ARN
    assert rows[0].tags is None
    assert rows[0].saml_metadata_document is None
    assert rows[0].assertion_encryption_mode is None


@pytest.mark.parametrize("transformer", [oidc_providers, saml_providers])
def test_provider_collection_returns_no_rows_for_successful_empty_list(transformer):
    assert _rows(transformer, FakeIAM()) == []


@pytest.mark.parametrize(
    "transformer,error_attribute,operation,arn,key,details",
    [
        (
            oidc_providers,
            "oidc_list_error",
            "ListOpenIDConnectProviders",
            OIDC_ARN,
            "OpenIDConnectProviderList",
            {"Url": "token.actions.githubusercontent.com"},
        ),
        (
            saml_providers,
            "saml_list_error",
            "ListSAMLProviders",
            SAML_ARN,
            "SAMLProviderList",
            {"SAMLMetadataDocument": SAML_METADATA},
        ),
    ],
)
@pytest.mark.parametrize("code", ["InternalError", "ThrottlingException"])
def test_provider_collection_continues_after_non_permission_list_failure(
    transformer, error_attribute, operation, arn, key, details, code, caplog
) -> None:
    from types import SimpleNamespace

    from openhound_aws.collection_errors import CollectionFailures

    other = "210987654321"
    iam = FakeIAM()
    setattr(
        iam,
        error_attribute,
        ClientError(
            {"Error": {"Code": code, "Message": "private provider response"}}, operation
        ),
    )
    healthy = FakeIAM()
    healthy_arn = arn.replace(ACCOUNT_ID, other)
    setattr(
        healthy,
        error_attribute.replace("_error", "_response"),
        {key: [{"Arn": healthy_arn}]},
    )
    setattr(
        healthy,
        error_attribute.replace("_list_error", "_details"),
        {healthy_arn: details},
    )

    class Auth(dict):
        failures = CollectionFailures()

    auth = Auth(
        {
            ACCOUNT_ID: _auth(iam)[ACCOUNT_ID],
            other: SimpleNamespace(
                account_id=other, endpoint_url=None, session=FakeSession(healthy)
            ),
        }
    )
    # A later failing scope must also preserve the earlier healthy account's row.
    accounts = dlt.resource(
        [_account(), Account(AccountId=other), _account()], name="provider_accounts"
    )
    with caplog.at_level(logging.INFO):
        rows = list(accounts | transformer(auth))
        auth.failures.log_summary()
    assert [(row.account_id, row.arn) for row in rows] == [(other, healthy_arn)]
    assert auth.failures.calls == {
        (f"iam:{operation}", code, ACCOUNT_ID, "global", "unknown"): 2
    }
    assert any(
        f"operation=iam:{operation}" in record.message and "count=2" in record.message
        for record in caplog.records
    )
    assert "private provider response" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize(
    "transformer,error_attribute,operation",
    [
        (oidc_providers, "oidc_list_error", "ListOpenIDConnectProviders"),
        (saml_providers, "saml_list_error", "ListSAMLProviders"),
    ],
)
@pytest.mark.parametrize("code", ["AccessDenied", "AccessDeniedException"])
def test_provider_collection_logs_and_skips_denied_list(
    transformer, error_attribute, operation, code, caplog
) -> None:
    iam = FakeIAM()
    setattr(
        iam,
        error_attribute,
        ClientError(
            {"Error": {"Code": code, "Message": "private provider response"}},
            operation,
        ),
    )

    with caplog.at_level(logging.INFO):
        assert _rows(transformer, iam) == []

    failures = [r for r in caplog.records if "AWS collection is partial:" in r.message]
    assert len(failures) == 1
    assert failures[0].levelno == logging.INFO
    assert f"iam:{operation}" in failures[0].message
    assert code in failures[0].message
    assert ACCOUNT_ID in failures[0].message
    assert "private provider response" not in caplog.text


@pytest.mark.parametrize("details", [{}, {"AssertionEncryptionMode": "Allowed"}])
def test_saml_provider_collection_preserves_unavailable_metadata(details) -> None:
    iam = FakeIAM()
    iam.saml_list_response = {"SAMLProviderList": [{"Arn": SAML_ARN}]}
    iam.saml_details = {SAML_ARN: details}

    provider = _rows(saml_providers, iam)[0]

    assert provider.saml_metadata_document is None
    assert provider.assertion_encryption_mode == details.get("AssertionEncryptionMode")


def test_unreadable_saml_metadata_withholds_one_provider_and_collection_continues(
    caplog,
) -> None:
    other = f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/Other"
    iam = FakeIAM()
    iam.saml_list_response = {"SAMLProviderList": [{"Arn": SAML_ARN}, {"Arn": other}]}
    iam.saml_details = {
        SAML_ARN: {"SAMLMetadataDocument": "<broken>"},
        other: {"SAMLMetadataDocument": SAML_METADATA},
    }

    with caplog.at_level(logging.INFO):
        broken, healthy = _rows(saml_providers, iam)

    assert broken.normalization_status.startswith("withheld")
    assert broken.issuer_entity_id is None and not broken.collection_partial
    assert healthy.normalization_status == "complete"
    assert "NormalizeSAMLMetadata" in caplog.text
    assert "<broken>" not in caplog.text


@pytest.mark.parametrize("after_conversion", [False, True])
def test_saml_provider_metadata_survives_collection_to_jsonl(
    tmp_path, monkeypatch, after_conversion
) -> None:
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    if after_conversion:
        from openhound.core.convert import Converter

        previous = Converter(
            "previous_graph", tmp_path / "input", None, tmp_path / "graph"
        ).pipeline
        assert previous.is_active

    # Source schemas otherwise inherit the active graph destination's direct naming.
    monkeypatch.setenv("SCHEMA__NAMING", "snake_case")
    iam = FakeIAM()
    iam.saml_list_response = {"SAMLProviderList": [{"Arn": SAML_ARN}]}
    iam.saml_details = {
        SAML_ARN: {
            "SAMLMetadataDocument": SAML_METADATA,
            "AssertionEncryptionMode": "Allowed",
        }
    }
    account_resource = dlt.resource([_account()], name="test_provider_accounts")
    source = dlt.source(
        lambda: account_resource | saml_providers(_auth(iam)), name="aws"
    )()
    # Preprocessing/conversion can disable compression in DLT global config.
    monkeypatch.setenv("DATA_WRITER__DISABLE_COMPRESSION", "false")
    output = tmp_path / "raw"
    result = Collector("bed_10240", output, progress=Progress.log).run(source)

    assert not result.has_failed_jobs
    records = []
    for path in output.rglob("*.jsonl.gz"):
        if "saml_providers" in path.parts:
            with gzip.open(path, "rt") as stream:
                records.extend(json.loads(line) for line in stream)
    assert len(records) == 1
    assert records[0]["saml_metadata_document"] == SAML_METADATA
    assert records[0]["normalization_status"] == "complete"
    assert records[0]["issuer_entity_id"] == "https://idp.example.test/Σ"
    assert records[0]["assertion_encryption_mode"] == "Allowed"
    restored = SAMLProvider.model_validate(records[0])
    assert restored.saml_metadata_document == SAML_METADATA
    assert restored.assertion_encryption_mode == "Allowed"
    properties = asdict(restored.as_node.properties)
    assert "saml_metadata_document" not in properties
    assert "assertion_encryption_mode" not in properties
    assert "X509Certificate" not in json.dumps(properties, default=str)
