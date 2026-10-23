import configparser
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.credentials import DeferredRefreshableCredentials
from botocore.exceptions import ClientError

from openhound_aws.auth import (
    AWSAuth,
    AWSOrganizationProfileCredentials,
    ManagementAuthenticationError,
    SourceContext,
    profile_session,
)
from openhound_aws.configure import (
    RuntimeSource,
    generate_organization_config,
    runtime_source_for_session,
    select_runtime_auth_mode,
)


def read_config(path):
    config = configparser.RawConfigParser()
    config.read(path)
    return config


@pytest.mark.parametrize(
    ("configured", "environment", "expected"),
    [
        ("auto", {}, "default_chain"),
        ("default_chain", {"AWS_ROLE_ARN": "role"}, "default_chain"),
    ],
)
def test_runtime_auth_mode_falls_back_to_boto_default_chain(
    configured, environment, expected
):
    assert select_runtime_auth_mode(configured, environment) == expected


def test_runtime_auth_mode_rejects_unknown_value():
    with pytest.raises(ValueError, match="Unsupported runtime_auth_mode"):
        select_runtime_auth_mode("invalid", {})


def test_auto_selects_web_identity_only_for_complete_existing_irsa_setup(tmp_path):
    token = tmp_path / "token"
    token.write_text("token-value")
    environment = {
        "AWS_ROLE_ARN": "arn:aws:iam::111111111111:role/Collector",
        "AWS_WEB_IDENTITY_TOKEN_FILE": str(token),
    }

    assert select_runtime_auth_mode("auto", environment) == "web_identity"
    assert select_runtime_auth_mode("auto", {**environment, "AWS_ROLE_ARN": ""}) == "default_chain"
    assert select_runtime_auth_mode(
        "auto", {**environment, "AWS_WEB_IDENTITY_TOKEN_FILE": str(tmp_path / "missing")}
    ) == "default_chain"


def test_explicit_web_identity_requires_role_and_existing_token(tmp_path):
    with pytest.raises(ValueError, match="requires AWS_ROLE_ARN"):
        select_runtime_auth_mode("web_identity", {})

    token = tmp_path / "token"
    token.write_text("never-copy-this-token")
    environment = {
        "AWS_ROLE_ARN": "arn:aws:iam::111111111111:role/Collector",
        "AWS_WEB_IDENTITY_TOKEN_FILE": str(token),
    }
    assert select_runtime_auth_mode("web_identity", environment) == "web_identity"


@pytest.mark.parametrize(
    ("method", "expected"),
    [
        ("env", "Environment"),
        ("iam-role", "Ec2InstanceMetadata"),
        ("container-role", "EcsContainer"),
    ],
)
def test_default_chain_maps_resolved_sdk_provider_to_supported_credential_source(
    method, expected
):
    source = runtime_source_for_session(
        SimpleNamespace(get_credentials=lambda: SimpleNamespace(method=method)),
        profile_name=None,
        auth_mode="default_chain",
        environ={},
    )
    assert source.credential_source == expected
    assert source.profile_name is None


def test_named_profile_from_aws_profile_environment_is_preserved():
    session = SimpleNamespace(
        profile_name="work-sso",
        get_credentials=lambda: SimpleNamespace(method="sso"),
    )
    source = runtime_source_for_session(
        session, profile_name=None, auth_mode="default_chain", environ={}
    )

    assert source.profile_name == "work-sso"


def test_role_profiles_use_management_source_chain_in_organization_root_mode(tmp_path):
    config_path, management_profile, profiles = generate_organization_config(
        tmp_path,
        management_account_id="111111111111",
        accounts=[
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
            {"Id": "333333333333", "Name": "Development"},
        ],
        member_role_name="MemberCollector",
        management_role_name="ManagementCollector",
        role_session_name="openhound-test",
        region_name="us-east-1",
        runtime_source=RuntimeSource(credential_source="Ec2InstanceMetadata"),
        management_is_source=False,
        children_use_management_profile=True,
    )
    config = read_config(config_path)

    assert management_profile == "openhound-management"
    assert profiles == {
        "222222222222": "openhound-account-222222222222",
        "333333333333": "openhound-account-333333333333",
    }
    management = config["profile openhound-management"]
    assert management["role_arn"] == "arn:aws:iam::111111111111:role/ManagementCollector"
    assert management["credential_source"] == "Ec2InstanceMetadata"
    for account_id, profile in profiles.items():
        role_profile = config[f"profile {profile}"]
        assert role_profile["role_arn"] == f"arn:aws:iam::{account_id}:role/MemberCollector"
        assert role_profile["source_profile"] == "openhound-management"
        assert "credential_source" not in role_profile


def test_explicit_source_profiles_use_runtime_supported_source_and_irsa_chain(tmp_path):
    token = tmp_path / "token"
    token.write_text("never-copy-this-token")
    source = RuntimeSource(
        profile_name="openhound-runtime-web-identity",
        web_identity_role_arn="arn:aws:iam::999999999999:role/Runtime",
        web_identity_token_file=str(token),
    )
    config_path, management_profile, profiles = generate_organization_config(
        tmp_path / "irsa",
        management_account_id="111111111111",
        accounts=[
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
        ],
        member_role_name="MemberCollector",
        management_role_name="ManagementCollector",
        role_session_name="openhound-test",
        region_name=None,
        runtime_source=source,
        management_is_source=False,
        children_use_management_profile=False,
    )
    config = read_config(config_path)

    assert management_profile == "openhound-management"
    assert config["profile openhound-runtime-web-identity"]["role_arn"] == source.web_identity_role_arn
    assert config["profile openhound-runtime-web-identity"]["web_identity_token_file"] == str(token)
    assert config["profile openhound-management"]["source_profile"] == "openhound-runtime-web-identity"
    assert config["profile openhound-account-222222222222"]["source_profile"] == "openhound-runtime-web-identity"
    assert "credential_source" not in config["profile openhound-account-222222222222"]
    assert "never-copy-this-token" not in config_path.read_text()
    assert profiles["222222222222"] == "openhound-account-222222222222"


def test_generated_config_preserves_named_profile_dependencies_and_sso_sessions(tmp_path):
    config_path, _, profiles = generate_organization_config(
        tmp_path,
        management_account_id="999999999999",
        accounts=[
            {"Id": "999999999999", "Name": "Management", "Status": "ACTIVE"},
            {"Id": "111111111111", "Name": "Member", "Status": "ACTIVE"},
        ],
        member_role_name="CollectorRole",
        management_role_name="ManagementRole",
        role_session_name="openhound-test",
        region_name=None,
        runtime_source=RuntimeSource(profile_name="collector-runtime"),
        management_is_source=False,
        children_use_management_profile=False,
        source_profile_configs={
            "collector-runtime": {
                "role_arn": "arn:aws:iam::111111111111:role/Runtime",
                "source_profile": "base-sso",
            },
            "base-sso": {"sso_session": "company", "sso_account_id": "111111111111"},
        },
        source_sso_session_configs={"company": {"sso_start_url": "https://example.invalid"}},
    )

    config = read_config(config_path)
    assert profiles["111111111111"] == "openhound-account-111111111111"
    assert config["profile collector-runtime"]["role_arn"].endswith(":role/Runtime")
    assert config["profile base-sso"]["sso_session"] == "company"
    assert config["sso-session company"]["sso_start_url"] == "https://example.invalid"


def test_source_profile_config_copies_recursive_profile_and_sso_dependencies(tmp_path):
    config_file = tmp_path / "aws-config"
    config_file.write_text(
        "[profile collector-runtime]\n"
        "role_arn = arn:aws:iam::111111111111:role/Runtime\n"
        "source_profile = base-sso\n\n"
        "[profile base-sso]\n"
        "sso_session = company\n"
        "sso_account_id = 111111111111\n"
        "sso_role_name = ReadOnly\n\n"
        "[sso-session company]\n"
        "sso_start_url = https://example.invalid\n"
        "sso_region = us-east-1\n"
    )
    credentials = AWSOrganizationProfileCredentials(config_file=str(config_file))
    profiles, sessions = AWSAuth(credentials)._source_profile_config("collector-runtime")

    assert set(profiles) == {"collector-runtime", "base-sso"}
    assert sessions["company"]["sso_start_url"] == "https://example.invalid"


def test_generated_config_never_copies_credentials_from_shared_credentials_file(tmp_path):
    config_file = tmp_path / "aws-config"
    credentials_file = tmp_path / "aws-credentials"
    config_file.write_text("[profile runtime-static]\nregion = us-east-1\n")
    credentials_file.write_text(
        "[runtime-static]\n"
        "aws_access_key_id = STATIC_ACCESS_KEY\n"
        "aws_secret_access_key = STATIC_SECRET_KEY\n"
        "aws_session_token = STATIC_SESSION_TOKEN\n"
    )
    credentials = AWSOrganizationProfileCredentials(
        config_file=str(config_file), credentials_file=str(credentials_file)
    )
    source_profiles, source_sso_sessions = AWSAuth(credentials)._source_profile_config(
        "runtime-static"
    )
    generated_path, _, _ = generate_organization_config(
        tmp_path / "generated",
        management_account_id="999999999999",
        accounts=[{"Id": "111111111111", "Name": "Member", "Status": "ACTIVE"}],
        member_role_name="CollectorRole",
        management_role_name="ManagementRole",
        role_session_name="openhound-test",
        region_name=None,
        runtime_source=RuntimeSource(profile_name="runtime-static"),
        management_is_source=False,
        children_use_management_profile=False,
        source_profile_configs=source_profiles,
        source_sso_session_configs=source_sso_sessions,
    )

    generated_text = generated_path.read_text()
    assert "region = us-east-1" in generated_text
    assert "STATIC_ACCESS_KEY" not in generated_text
    assert "STATIC_SECRET_KEY" not in generated_text
    assert "STATIC_SESSION_TOKEN" not in generated_text


def test_existing_generated_config_is_backed_up_before_regeneration(tmp_path):
    options = {
        "management_account_id": "111111111111",
        "accounts": [
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
        ],
        "member_role_name": "MemberCollector",
        "management_role_name": "ManagementCollector",
        "role_session_name": "openhound-test",
        "region_name": "us-east-1",
        "runtime_source": RuntimeSource(credential_source="EcsContainer"),
        "management_is_source": True,
        "children_use_management_profile": False,
    }
    config_path, _, _ = generate_organization_config(tmp_path, **options)
    config_path.write_text("# preserve the previous generated config\n")

    generate_organization_config(tmp_path, **options)

    backups = list(tmp_path.glob("config.*.bak"))
    assert len(backups) == 1
    assert backups[0].read_text() == "# preserve the previous generated config\n"
    assert "credential_source = EcsContainer" in config_path.read_text()


def test_source_account_mode_uses_runtime_source_on_each_child(tmp_path):
    config_path, management_profile, profiles = generate_organization_config(
        tmp_path,
        management_account_id="111111111111",
        accounts=[
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
        ],
        member_role_name="MemberCollector",
        management_role_name="ManagementCollector",
        role_session_name="openhound-test",
        region_name=None,
        runtime_source=RuntimeSource(credential_source="Environment"),
        management_is_source=True,
        children_use_management_profile=False,
    )
    config = read_config(config_path)

    assert management_profile is None
    assert config["profile openhound-account-222222222222"]["credential_source"] == "Environment"
    assert "source_profile" not in config["profile openhound-account-222222222222"]
    assert profiles == {"222222222222": "openhound-account-222222222222"}


def test_management_authentication_failure_stops_before_account_discovery(
    tmp_path, monkeypatch
):
    credentials = AWSOrganizationProfileCredentials(
        org_role_name="Collector",
        source_account="111111111111",
        management_account_id="111111111111",
        auto_generate_config=False,
        config_file=str(tmp_path / "config"),
        credentials_file=str(tmp_path / "credentials"),
    )
    auth = AWSAuth(credentials)
    context = Mock(account_id="111111111111", endpoint_url=None)
    context.session.client.return_value.get_caller_identity.side_effect = ClientError(
        {"Error": {"Code": "ExpiredToken", "Message": "sensitive-token"}},
        "GetCallerIdentity",
    )
    monkeypatch.setattr(AWSAuth, "management_ctx", property(lambda _: context))
    monkeypatch.setattr(AWSAuth, "source_ctx", property(lambda _: context))
    monkeypatch.setattr(
        auth,
        "_list_organization_accounts",
        lambda _: pytest.fail("Account discovery ran after management auth failed"),
    )

    with pytest.raises(ManagementAuthenticationError) as error:
        auth.validate_management_authentication()

    assert "ExpiredToken" in str(error.value)
    assert "sensitive-token" not in str(error.value)
    assert str(tmp_path / "config") in str(error.value)
    context.session.client.return_value.get_paginator.assert_not_called()


def test_startup_generation_populates_profiles_for_three_active_accounts(
    tmp_path, monkeypatch
):
    credentials = AWSOrganizationProfileCredentials(
        org_role_name="Collector",
        source_account="111111111111",
        management_account_id="111111111111",
        generated_config_dir=str(tmp_path),
    )
    auth = AWSAuth(credentials)

    class RuntimeCredentials:
        method = "iam-role"

    runtime = SourceContext(
        account_id="111111111111",
        endpoint_url=None,
        region_name="us-east-1",
        session=SimpleNamespace(
            get_credentials=lambda: RuntimeCredentials(),
            client=lambda service, **_: SimpleNamespace(
                get_caller_identity=lambda: {"Account": "111111111111"}
            ),
        ),
    )
    organizations = Mock()
    organizations.get_paginator.return_value.paginate.return_value = [
        {
            "Accounts": [
                {"Id": "111111111111", "Name": "Management", "Status": "ACTIVE"},
                {"Id": "222222222222", "Name": "Production", "Status": "ACTIVE"},
                {"Id": "333333333333", "Name": "Development", "Status": "ACTIVE"},
            ]
        }
    ]
    management = SourceContext(
        account_id="111111111111",
        endpoint_url=None,
        region_name="us-east-1",
        session=SimpleNamespace(
            client=lambda service, **_: (
                SimpleNamespace(
                    get_caller_identity=lambda: {"Account": "111111111111"}
                )
                if service == "sts"
                else organizations
            )
        ),
    )
    monkeypatch.setattr(auth, "_context_for_profile", lambda _: runtime)
    monkeypatch.setattr(auth, "_management_ctx_from_source", lambda _: management)

    auth.validate_management_authentication()

    config = read_config(tmp_path / "config")
    assert set(auth._generated_profiles) == {"222222222222", "333333333333"}
    assert config["profile openhound-account-222222222222"]["credential_source"] == "Ec2InstanceMetadata"
    assert config["profile openhound-account-333333333333"]["credential_source"] == "Ec2InstanceMetadata"
    assert not config.has_section("profile openhound-account-111111111111")


def test_generated_child_auth_failure_skips_only_that_account(
    tmp_path, monkeypatch, caplog
):
    credentials = AWSOrganizationProfileCredentials(
        org_role_name="Collector", generated_config_dir=str(tmp_path)
    )
    auth = AWSAuth(credentials)
    auth._generated_config_file = tmp_path / "config"
    auth._generated_profiles = {"222222222222": "openhound-account-222222222222"}
    auth._account_names = {"222222222222": "Production"}
    monkeypatch.setattr(
        auth,
        "_context_for_generated_profile",
        Mock(side_effect=ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole")),
    )

    assert auth.context_for_account("222222222222") is None
    assert "222222222222 (Production)" in caplog.text
    assert "AccessDenied" in caplog.text


def test_boto3_loads_generated_irsa_and_target_profiles_as_refreshable(tmp_path):
    token = tmp_path / "token"
    token.write_text("token-that-must-not-be-copied")
    config_path, _, _ = generate_organization_config(
        tmp_path / "generated",
        management_account_id="111111111111",
        accounts=[
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
        ],
        member_role_name="MemberCollector",
        management_role_name="ManagementCollector",
        role_session_name="openhound-test",
        region_name="us-east-1",
        runtime_source=RuntimeSource(
            profile_name="openhound-runtime-web-identity",
            web_identity_role_arn="arn:aws:iam::999999999999:role/Runtime",
            web_identity_token_file=str(token),
        ),
        management_is_source=False,
        children_use_management_profile=False,
    )
    credentials = AWSOrganizationProfileCredentials(
        org_role_name="MemberCollector",
        config_file=str(config_path),
        credentials_file=str(tmp_path / "credentials"),
    )
    (tmp_path / "credentials").write_text("")

    target_session = profile_session(
        credentials,
        "openhound-account-222222222222",
        config_file_override=config_path,
    )
    target_credentials = target_session.get_credentials()

    assert isinstance(target_credentials, DeferredRefreshableCredentials)
    assert target_credentials.method == "assume-role"
    assert "token-that-must-not-be-copied" not in config_path.read_text()


def test_boto3_resolves_environment_source_for_generated_role_profile(
    tmp_path, monkeypatch
):
    config_path, _, _ = generate_organization_config(
        tmp_path,
        management_account_id="111111111111",
        accounts=[
            {"Id": "111111111111", "Name": "Management"},
            {"Id": "222222222222", "Name": "Production"},
        ],
        member_role_name="MemberCollector",
        management_role_name="ManagementCollector",
        role_session_name="openhound-test",
        region_name=None,
        runtime_source=RuntimeSource(credential_source="Environment"),
        management_is_source=True,
        children_use_management_profile=False,
    )
    credentials = AWSOrganizationProfileCredentials(
        org_role_name="MemberCollector",
        config_file=str(config_path),
        credentials_file=str(tmp_path / "credentials"),
    )
    (tmp_path / "credentials").write_text("")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA0000000000000000")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    session = profile_session(
        credentials,
        "openhound-account-222222222222",
        config_file_override=config_path,
    )

    resolved = session.get_credentials()
    assert isinstance(resolved, DeferredRefreshableCredentials)
    assert resolved.method == "assume-role"
