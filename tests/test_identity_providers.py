from datetime import datetime

import dlt
from botocore.exceptions import ClientError

from openhound_aws.models.account import Account
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models.oidc_provider import OIDCProvider
from openhound_aws.models.saml_provider import SAMLProvider
from openhound_aws.resources.iam import oidc_providers, saml_providers


ACCOUNT_ID = "123456789012"
SAML_ARN = f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/CorpSSO"
OIDC_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
)


class EmptyPermissionLookup:
    def permissions_for_resource(self, resource_arn: str) -> tuple:
        return ()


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
            "CreateDate": datetime(2024, 1, 1),
            "ValidUntil": datetime(2025, 1, 1),
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    provider._lookup = EmptyPermissionLookup()

    node = provider.as_node
    edges = list(provider.edges)

    assert node.kinds == [nk.SAML_PROVIDER]
    assert node.properties.arn == SAML_ARN
    assert node.properties.provider_name == "CorpSSO"
    assert node.properties.create_date == "2024-01-01T00:00:00"
    assert node.properties.valid_until == "2025-01-01T00:00:00"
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
            "CreateDate": datetime(2024, 1, 1),
        }
    )
    provider._lookup = EmptyPermissionLookup()

    node = provider.as_node
    edges = list(provider.edges)

    assert node.kinds == [nk.OIDC_PROVIDER]
    assert node.properties.arn == OIDC_ARN
    assert node.properties.create_date == "2024-01-01T00:00:00"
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
                "CreateDate": datetime(2024, 1, 1),
                "ValidUntil": datetime(2025, 1, 1),
            }
        ]
    }
    iam.saml_details = {
        SAML_ARN: {
            "CreateDate": datetime(2024, 1, 2),
            "ValidUntil": datetime(2025, 1, 1),
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    }

    rows = _rows(saml_providers, iam)

    assert len(rows) == 1
    assert rows[0].account_id == ACCOUNT_ID
    assert rows[0].arn == SAML_ARN
    assert rows[0].create_date == datetime(2024, 1, 1)
    assert rows[0].valid_until == datetime(2025, 1, 1)
    assert rows[0].tags_flat == ["env=prod"]


def test_oidc_provider_collection_enriches_listed_provider() -> None:
    iam = FakeIAM()
    iam.oidc_list_response = {"OpenIDConnectProviderList": [{"Arn": OIDC_ARN}]}
    iam.oidc_details = {
        OIDC_ARN: {
            "Url": "token.actions.githubusercontent.com",
            "ClientIDList": ["sts.amazonaws.com"],
            "ThumbprintList": ["abcdef"],
            "CreateDate": datetime(2024, 1, 1),
        }
    }

    rows = _rows(oidc_providers, iam)

    assert len(rows) == 1
    assert rows[0].account_id == ACCOUNT_ID
    assert rows[0].arn == OIDC_ARN
    assert rows[0].provider_url == "token.actions.githubusercontent.com"
    assert rows[0].client_id_list == ["sts.amazonaws.com"]
    assert rows[0].thumbprint_list == ["abcdef"]
    assert rows[0].create_date == datetime(2024, 1, 1)


def test_provider_collection_keeps_listed_arn_when_detail_fetch_fails() -> None:
    iam = FakeIAM()
    iam.saml_list_response = {"SAMLProviderList": [{"Arn": SAML_ARN}]}
    iam.saml_get_error = _client_error()

    rows = _rows(saml_providers, iam)

    assert len(rows) == 1
    assert rows[0].arn == SAML_ARN
    assert rows[0].tags is None


def test_provider_collection_returns_no_rows_when_list_fails() -> None:
    iam = FakeIAM()
    iam.oidc_list_error = _client_error()

    assert _rows(oidc_providers, iam) == []
