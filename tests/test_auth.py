import logging
from typing import Union
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError
from dlt.common.configuration.resolve import initialize_credentials

import openhound_aws.auth as auth_module
from openhound_aws.auth import (
    AWSAuth,
    AWSMultiProfileCredentials,
    AWSOrganizationProfileCredentials,
    AWSProfileCredentials,
)
from openhound_aws.resources.account import accounts
from openhound_aws.source import source


class FakeSTSClient:
    def __init__(self, account_id: str) -> None:
        self.account_id = account_id
        self.assume_role_calls: list[dict[str, str]] = []

    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": self.account_id}

    def assume_role(self, **kwargs) -> dict:
        self.assume_role_calls.append(kwargs)
        return {
            "Credentials": {
                "AccessKeyId": "assumed-access-key",
                "SecretAccessKey": "assumed-secret-key",
                "SessionToken": "assumed-session-token",
            }
        }


class FakeSession:
    def __init__(
        self,
        profile_name: str | None,
        account_id: str,
        region_name: str | None,
    ) -> None:
        self.profile_name = profile_name
        self.region_name = region_name
        self.sts = FakeSTSClient(account_id)
        self._session = FakeBotocoreSession()

    def client(self, service_name: str, **kwargs):
        assert service_name == "sts"
        return self.sts


class FakeBotocoreSession:
    def __init__(self) -> None:
        self.default_client_config = None

    def set_default_client_config(self, config) -> None:
        self.default_client_config = config


class SessionFactory:
    def __init__(self, profile_accounts: dict[str, str]) -> None:
        self.profile_accounts = profile_accounts
        self.sessions: list[FakeSession] = []

    def __call__(
        self,
        *,
        profile_name: str | None = None,
        region_name: str | None = None,
        **kwargs,
    ) -> FakeSession:
        account_id = (
            self.profile_accounts[profile_name]
            if profile_name is not None
            else "assumed-account"
        )
        session = FakeSession(profile_name, account_id, region_name)
        self.sessions.append(session)
        return session


CredentialTypes = Union[
    AWSOrganizationProfileCredentials,
    AWSMultiProfileCredentials,
    AWSProfileCredentials,
]


def test_dlt_resolves_each_credential_mode() -> None:
    assert isinstance(
        initialize_credentials(CredentialTypes, {"profile_name": "standalone"}),
        AWSProfileCredentials,
    )
    assert isinstance(
        initialize_credentials(
            CredentialTypes,
            {"profile_names": ["production", "development"]},
        ),
        AWSMultiProfileCredentials,
    )
    assert isinstance(
        initialize_credentials(
            CredentialTypes,
            {"profile_name": "management", "org_role_name": "CollectorRole"},
        ),
        AWSOrganizationProfileCredentials,
    )
    assert isinstance(
        initialize_credentials(CredentialTypes, {"org_role_name": "CollectorRole"}),
        AWSOrganizationProfileCredentials,
    )


def test_multi_profile_auth_builds_account_contexts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "development": "222222222222",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    auth = AWSAuth(
        AWSMultiProfileCredentials(
            profile_names=["production", "development", "production"]
        )
    )

    assert sessions.sessions == []
    assert [context.account_id for context in auth.seed_contexts] == [
        "111111111111",
        "222222222222",
    ]
    assert auth["111111111111"].session.profile_name == "production"
    assert auth["222222222222"].session.profile_name == "development"
    assert auth.organization_ctx is None
    assert len(sessions.sessions) == 2


def test_auth_configures_each_session_with_the_source_client_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"production": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSMultiProfileCredentials(profile_names=["production"]),
        max_pool_connections=75,
        connect_timeout=10,
        read_timeout=20,
        max_attempts=4,
    )

    next(auth.iter_seed_contexts())

    config = sessions.sessions[0]._session.default_client_config
    assert config.max_pool_connections == 75
    assert config.connect_timeout == 10
    assert config.read_timeout == 20
    assert config.retries["max_attempts"] == 4


@pytest.mark.parametrize("profile_names", [[], [""], ["production", " "]])
def test_multi_profile_auth_rejects_missing_profile_names(
    monkeypatch: pytest.MonkeyPatch,
    profile_names: list[str],
) -> None:
    sessions = SessionFactory({"production": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    with pytest.raises(ValueError):
        AWSAuth(AWSMultiProfileCredentials(profile_names=profile_names))


def test_multi_profile_auth_rejects_duplicate_account_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "production-readonly": "111111111111",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    auth = AWSAuth(
        AWSMultiProfileCredentials(
            profile_names=["production", "production-readonly"]
        )
    )

    with pytest.raises(ValueError, match="resolve to the same account 111111111111"):
        tuple(auth.seed_contexts)


def test_multi_profile_missing_account_does_not_assume_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"production": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(AWSMultiProfileCredentials(profile_names=["production"]))

    assert auth.context_for_account("222222222222") is None
    assert sessions.sessions == []


def test_multi_profile_accounts_resolve_contexts_as_they_are_consumed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "development": "222222222222",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSMultiProfileCredentials(profile_names=["production", "development"])
    )

    account_rows = accounts.__wrapped__(auth)
    assert sessions.sessions == []

    assert next(account_rows) == {"AccountId": "111111111111"}
    assert [session.profile_name for session in sessions.sessions] == ["production"]
    assert auth["111111111111"].session is sessions.sessions[0]
    assert len(sessions.sessions) == 1

    assert next(account_rows) == {"AccountId": "222222222222"}
    assert [session.profile_name for session in sessions.sessions] == [
        "production",
        "development",
    ]


def test_multi_profile_contexts_seed_existing_account_fanout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "development": "222222222222",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSMultiProfileCredentials(profile_names=["production", "development"])
    )

    assert list(accounts.__wrapped__(auth)) == [
        {"AccountId": "111111111111"},
        {"AccountId": "222222222222"},
    ]


def test_multi_profile_accounts_skip_profile_that_cannot_authenticate(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sessions = SessionFactory(
        {
            "denied": "111111111111",
            "development": "222222222222",
        }
    )
    denied = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "not authorized to perform: sts:AssumeRole",
            }
        },
        "AssumeRole",
    )
    original_build_context = AWSAuth._build_context

    def build_context(auth: AWSAuth, session: FakeSession):
        if session.profile_name == "denied":
            raise denied
        return original_build_context(auth, session)

    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    monkeypatch.setattr(AWSAuth, "_build_context", build_context)
    auth = AWSAuth(
        AWSMultiProfileCredentials(profile_names=["denied", "development"])
    )

    with caplog.at_level(logging.WARNING, logger="openhound_aws.auth"):
        account_rows = list(accounts.__wrapped__(auth))

    assert account_rows == [{"AccountId": "222222222222"}]
    assert "Skipping AWS profile 'denied': failed to authenticate" in caplog.text


def test_organization_auth_still_assumes_child_account_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"management": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="management",
            org_role_name="CollectorRole",
        )
    )

    child = auth.context_for_account("222222222222")

    assert child is not None
    assert child.account_id == "222222222222"
    assert sessions.sessions[0].sts.assume_role_calls == [
        {
            "RoleArn": "arn:aws:iam::222222222222:role/CollectorRole",
            "RoleSessionName": "openhound-aws-org-collection",
        }
    ]
    for session in sessions.sessions:
        config = session._session.default_client_config
        assert config.max_pool_connections == 50
        assert config.connect_timeout == 15
        assert config.read_timeout == 15
        assert config.retries["max_attempts"] == 3


def test_organization_auth_uses_default_credential_chain_without_a_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(AWSOrganizationProfileCredentials(org_role_name="CollectorRole"))

    context = auth.management_ctx

    assert context.account_id == "assumed-account"
    assert sessions.sessions[0].profile_name is None


def test_organization_accounts_skip_members_without_context() -> None:
    denied_account_id = "222222222222"
    accessible_account_id = "333333333333"
    organizations = Mock()
    organizations.get_paginator.return_value.paginate.return_value = [
        {
            "Accounts": [
                {"Id": denied_account_id, "Status": "ACTIVE"},
                {"Id": accessible_account_id, "Status": "ACTIVE"},
            ]
        }
    ]
    auth = Mock()
    auth.organization_credentials.include_management_account = False
    auth.management_ctx.account_id = "111111111111"
    auth.management_ctx.endpoint_url = None
    auth.management_ctx.session.client.return_value = organizations
    auth.context_for_account.side_effect = [None, Mock()]

    assert list(accounts.__wrapped__(auth)) == [
        {"AccountId": accessible_account_id, "Arn": None}
    ]
    assert auth.context_for_account.call_args_list == [
        call(denied_account_id),
        call(accessible_account_id),
    ]


def test_multi_profile_source_omits_organization_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "development": "222222222222",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    aws_resources = source.__wrapped__(
        credentials=AWSMultiProfileCredentials(
            profile_names=["production", "development"]
        )
    )
    resource_names = {resource.name for resource in aws_resources}

    assert "accounts" in resource_names
    assert "organizations" not in resource_names
    assert "organization_relationships" not in resource_names
    assert "service_control_policies" not in resource_names
    assert "resource_control_policies" not in resource_names
    assert sessions.sessions == []


def test_decorated_source_construction_does_not_initialize_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {
            "production": "111111111111",
            "development": "222222222222",
        }
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    source(
        credentials=AWSMultiProfileCredentials(
            profile_names=["production", "development"]
        )
    )

    assert sessions.sessions == []


def test_single_profile_source_preserves_organization_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"standalone": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)

    aws_resources = source.__wrapped__(
        credentials=AWSProfileCredentials(profile_name="standalone")
    )
    resource_names = {resource.name for resource in aws_resources}

    assert "organizations" in resource_names
    assert "organization_relationships" in resource_names
    assert "service_control_policies" in resource_names
    assert "resource_control_policies" in resource_names
    assert sessions.sessions == []
