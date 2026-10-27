import logging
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


class FakeOrganizationsClient:
    def __init__(self, management_account_id: str | None) -> None:
        self.management_account_id = management_account_id
        self.describe_organization_calls = 0

    def describe_organization(self) -> dict:
        self.describe_organization_calls += 1
        if self.management_account_id is None:
            return {}
        return {"Organization": {"MasterAccountId": self.management_account_id}}


class FakeSession:
    def __init__(
        self,
        profile_name: str | None,
        account_id: str,
        region_name: str | None,
        management_account_id: str | None = None,
    ) -> None:
        self.profile_name = profile_name
        self.region_name = region_name
        self.sts = FakeSTSClient(account_id)
        self.organizations = FakeOrganizationsClient(management_account_id)
        self._session = FakeBotocoreSession()

    def client(self, service_name: str, **kwargs):
        if service_name == "organizations":
            return self.organizations

        assert service_name == "sts"
        return self.sts


class FakeBotocoreSession:
    def __init__(self) -> None:
        self.default_client_config = None

    def set_default_client_config(self, config) -> None:
        self.default_client_config = config


class SessionFactory:
    def __init__(
        self,
        profile_accounts: dict[str, str],
        management_account_id: str | None = None,
    ) -> None:
        self.profile_accounts = profile_accounts
        self.management_account_id = management_account_id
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
        session = FakeSession(
            profile_name,
            account_id,
            region_name,
            management_account_id=self.management_account_id,
        )
        self.sessions.append(session)
        return session


CredentialTypes = (
    AWSOrganizationProfileCredentials
    | AWSMultiProfileCredentials
    | AWSProfileCredentials
)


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
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            org_role_name="CollectorRole", management_account_id="assumed-account"
        )
    )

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
                {
                    "Id": accessible_account_id,
                    "Name": "Production",
                    "Status": "ACTIVE",
                },
            ]
        }
    ]
    auth = Mock()
    auth.organization_credentials.collect_management_account = False
    auth.management_ctx.account_id = "111111111111"
    auth.management_ctx.endpoint_url = None
    auth.management_ctx.session.client.return_value = organizations
    auth.context_for_account.side_effect = [None, Mock()]

    assert list(accounts.__wrapped__(auth)) == [
        {
            "AccountId": accessible_account_id,
            "Arn": None,
            "Name": "Production",
        }
    ]
    assert auth.context_for_account.call_args_list == [
        call(denied_account_id),
        call(accessible_account_id),
    ]


def test_organization_accounts_preserve_management_account_name() -> None:
    management_account_id = "111111111111"
    organizations = Mock()
    organizations.get_paginator.return_value.paginate.return_value = [
        {
            "Accounts": [
                {
                    "Id": management_account_id,
                    "Name": "Management",
                    "Status": "ACTIVE",
                }
            ]
        }
    ]
    auth = Mock()
    auth.organization_credentials.collect_management_account = True
    auth.management_ctx.account_id = management_account_id
    auth.management_ctx.endpoint_url = None
    auth.management_ctx.session.client.return_value = organizations

    assert list(accounts.__wrapped__(auth)) == [
        {
            "AccountId": management_account_id,
            "Name": "Management",
        }
    ]
    auth.context_for_account.assert_not_called()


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


def test_dlt_resolves_source_account_organization_mode() -> None:
    credentials = initialize_credentials(
        CredentialTypes,
        {
            "profile_name": "security-tooling",
            "org_role_name": "CollectorRole",
            "source_account": "999999999999",
        },
    )

    assert isinstance(credentials, AWSOrganizationProfileCredentials)
    assert credentials.uses_source_account
    assert credentials.management_assume_role_name == "CollectorRole"
    # The management account is reached through the same assume-role path as
    # every child account, so it is collected without an extra opt-in.
    assert credentials.collect_management_account


def test_management_profile_mode_keeps_management_account_opt_in() -> None:
    credentials = initialize_credentials(
        CredentialTypes,
        {"profile_name": "management", "org_role_name": "CollectorRole"},
    )

    assert isinstance(credentials, AWSOrganizationProfileCredentials)
    assert not credentials.uses_source_account
    assert not credentials.collect_management_account

    credentials.include_management_account = True
    assert credentials.collect_management_account


def test_source_account_mode_can_exclude_the_management_account() -> None:
    credentials = AWSOrganizationProfileCredentials(
        profile_name="security-tooling",
        org_role_name="CollectorRole",
        source_account="999999999999",
        include_management_account=False,
    )

    assert not credentials.collect_management_account


def test_source_account_assumes_management_then_child_accounts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
        )
    )

    management = auth.management_ctx
    child = auth.context_for_account("222222222222")

    assert management.account_id == "111111111111"
    assert management.session is not auth.source_ctx.session
    assert child is not None
    assert child.account_id == "222222222222"
    assert auth.organization_ctx is management
    assert auth["111111111111"] is management

    # Both hops are assumed from the source account, never from the
    # management account's assumed session.
    source_session = sessions.sessions[0]
    assert source_session.profile_name == "security-tooling"
    assert source_session.sts.assume_role_calls == [
        {
            "RoleArn": "arn:aws:iam::111111111111:role/CollectorRole",
            "RoleSessionName": "openhound-aws-org-collection",
        },
        {
            "RoleArn": "arn:aws:iam::222222222222:role/CollectorRole",
            "RoleSessionName": "openhound-aws-org-collection",
        },
    ]
    assert management.session.sts.assume_role_calls == []


def test_source_account_reuses_the_resolved_management_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
        )
    )

    assert auth.management_ctx is auth.management_ctx
    assert len(sessions.sessions[0].sts.assume_role_calls) == 1


def test_source_account_assumes_a_dedicated_management_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
            management_role_name="ManagementCollectorRole",
        )
    )

    assert auth.management_ctx.account_id == "111111111111"
    assert sessions.sessions[0].sts.assume_role_calls == [
        {
            "RoleArn": "arn:aws:iam::111111111111:role/ManagementCollectorRole",
            "RoleSessionName": "openhound-aws-org-collection",
        }
    ]


def test_source_account_discovers_the_management_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory(
        {"security-tooling": "999999999999"},
        management_account_id="111111111111",
    )
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
        )
    )

    assert auth.management_ctx.account_id == "111111111111"
    assert sessions.sessions[0].organizations.describe_organization_calls == 1


def test_source_account_without_an_organization_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
        )
    )

    with pytest.raises(RuntimeError, match="set management_account_id"):
        _ = auth.management_ctx


def test_source_account_that_is_the_management_account_skips_assume_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"management": "111111111111"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="management",
            org_role_name="CollectorRole",
            source_account="111111111111",
            management_account_id="111111111111",
        )
    )

    assert auth.management_ctx is auth.source_ctx
    assert sessions.sessions[0].sts.assume_role_calls == []


def test_source_account_mismatch_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="888888888888",
            management_account_id="111111111111",
        )
    )

    with pytest.raises(ValueError, match="not the configured source_account"):
        _ = auth.management_ctx


def test_unreachable_management_account_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    denied = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "not authorized to perform: sts:AssumeRole",
            }
        },
        "AssumeRole",
    )

    def assume_role(**kwargs):
        raise denied

    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
        )
    )
    monkeypatch.setattr(auth.source_ctx.session.sts, "assume_role", assume_role)

    with pytest.raises(RuntimeError, match="organization collection cannot continue"):
        _ = auth.management_ctx


def test_source_account_accounts_resource_collects_management_and_children(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
        )
    )
    management_organizations = Mock()
    management_organizations.get_paginator.return_value.paginate.return_value = [
        {
            "Accounts": [
                {"Id": "111111111111", "Status": "ACTIVE", "Arn": "mgmt-arn"},
                {"Id": "222222222222", "Status": "ACTIVE", "Arn": "child-arn"},
                {"Id": "333333333333", "Status": "SUSPENDED", "Arn": "closed-arn"},
            ]
        }
    ]
    monkeypatch.setattr(
        auth.management_ctx.session, "client", lambda *a, **k: management_organizations
    )

    assert list(accounts.__wrapped__(auth)) == [
        {"AccountId": "111111111111"},
        {"AccountId": "222222222222", "Arn": "child-arn"},
    ]


def test_management_account_lookup_uses_the_management_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = SessionFactory({"security-tooling": "999999999999"})
    monkeypatch.setattr(auth_module.boto3.session, "Session", sessions)
    auth = AWSAuth(
        AWSOrganizationProfileCredentials(
            profile_name="security-tooling",
            org_role_name="CollectorRole",
            source_account="999999999999",
            management_account_id="111111111111",
            management_role_name="ManagementCollectorRole",
        )
    )

    # Reached through the generic account lookup before management_ctx is
    # resolved, the management account still uses its own role.
    context = auth.context_for_account("111111111111")

    assert context is auth.management_ctx
    assert sessions.sessions[0].sts.assume_role_calls == [
        {
            "RoleArn": "arn:aws:iam::111111111111:role/ManagementCollectorRole",
            "RoleSessionName": "openhound-aws-org-collection",
        }
    ]
