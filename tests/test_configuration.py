import configparser
from types import SimpleNamespace

import pytest
from botocore.credentials import DeferredRefreshableCredentials

from openhound_aws.auth import profile_session
from openhound_aws.configure import (
    COLLECT_KEY,
    ORGANIZATION_MANAGEMENT_KEY,
    RuntimeSource,
    generate_organization_config,
    runtime_source_for_session,
    select_runtime_auth_mode,
)

MANAGEMENT = "111111111111"
MEMBER = "222222222222"
ACCOUNTS = [
    {"Id": MANAGEMENT, "Name": "Management"},
    {"Id": MEMBER, "Name": "Production"},
]


def read_config(path):
    config = configparser.RawConfigParser()
    config.read(path)
    return config


def generate(
    tmp_path,
    *,
    runtime_source,
    management_role_name="ManagementCollector",
    member_role_source="management",
    **kwargs,
):
    return generate_organization_config(
        tmp_path / "generated",
        management_account_id=MANAGEMENT,
        accounts=ACCOUNTS,
        member_role_name="MemberCollector",
        member_role_source=member_role_source,
        management_role_name=management_role_name,
        role_session_name="openhound-test",
        runtime_source=runtime_source,
        **kwargs,
    )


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
    assert (
        select_runtime_auth_mode("auto", {**environment, "AWS_ROLE_ARN": ""})
        == "default_chain"
    )
    assert (
        select_runtime_auth_mode(
            "auto",
            {**environment, "AWS_WEB_IDENTITY_TOKEN_FILE": str(tmp_path / "missing")},
        )
        == "default_chain"
    )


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


@pytest.mark.parametrize(
    "credential_source", ["EcsContainer", "Ec2InstanceMetadata", "Environment"]
)
def test_runtime_source_roots_the_management_hop_and_members_chain_through_it(
    tmp_path, credential_source
):
    config = read_config(
        generate(
            tmp_path, runtime_source=RuntimeSource(credential_source=credential_source)
        )
    )

    management = config["profile openhound-management"]
    assert (
        management["role_arn"] == f"arn:aws:iam::{MANAGEMENT}:role/ManagementCollector"
    )
    assert management["role_session_name"] == "openhound-test"
    assert management["credential_source"] == credential_source
    assert management[COLLECT_KEY] == "true"
    assert management[ORGANIZATION_MANAGEMENT_KEY] == "true"

    member = config[f"profile openhound-account-{MEMBER}"]
    assert member["role_arn"] == f"arn:aws:iam::{MEMBER}:role/MemberCollector"
    assert member["source_profile"] == "openhound-management"
    assert "credential_source" not in member
    assert member[COLLECT_KEY] == "true"
    assert ORGANIZATION_MANAGEMENT_KEY not in member
    assert f"profile openhound-account-{MANAGEMENT}" not in config
    assert "region" not in management and "region" not in member


def test_named_source_profile_is_copied_and_roots_the_chain(tmp_path):
    config = read_config(
        generate(
            tmp_path,
            runtime_source=RuntimeSource(profile_name="tooling"),
            source_profile_configs={
                "tooling": {"sso_session": "corp", "sso_account_id": "999999999999"}
            },
            source_sso_session_configs={"corp": {"sso_start_url": "https://example"}},
        )
    )

    assert config["profile openhound-management"]["source_profile"] == "tooling"
    assert config["profile tooling"]["sso_session"] == "corp"
    assert COLLECT_KEY not in config["profile tooling"]
    assert config["sso-session corp"]["sso_start_url"] == "https://example"
    assert config[f"profile openhound-account-{MEMBER}"]["source_profile"] == (
        "openhound-management"
    )


def test_source_profile_that_is_the_management_role_gets_no_extra_hop(tmp_path):
    config = read_config(
        generate(
            tmp_path,
            runtime_source=RuntimeSource(profile_name="management"),
            management_role_name=None,
            source_profile_configs={
                "management": {
                    "role_arn": f"arn:aws:iam::{MANAGEMENT}:role/CollectorRole",
                    "credential_source": "EcsContainer",
                }
            },
        )
    )

    assert "profile openhound-management" not in config
    management = config["profile management"]
    assert management["role_arn"] == f"arn:aws:iam::{MANAGEMENT}:role/CollectorRole"
    assert management[COLLECT_KEY] == "true"
    assert management[ORGANIZATION_MANAGEMENT_KEY] == "true"
    assert (
        config[f"profile openhound-account-{MEMBER}"]["source_profile"] == "management"
    )


def test_bare_runtime_management_identity_gives_members_its_credential_source(tmp_path):
    config = read_config(
        generate(
            tmp_path,
            runtime_source=RuntimeSource(credential_source="EcsContainer"),
            management_role_name=None,
        )
    )

    management = config["profile openhound-management"]
    assert "role_arn" not in management and "credential_source" not in management
    assert management[ORGANIZATION_MANAGEMENT_KEY] == "true"
    member = config[f"profile openhound-account-{MEMBER}"]
    assert member["credential_source"] == "EcsContainer"
    assert "source_profile" not in member


def test_environment_credentials_cannot_be_the_management_identity(tmp_path):
    with pytest.raises(ValueError, match="Environment credentials"):
        generate(
            tmp_path,
            runtime_source=RuntimeSource(credential_source="Environment"),
            management_role_name=None,
        )


def test_region_falls_back_to_aws_region_then_us_east_1(tmp_path, monkeypatch):
    config_path = tmp_path / "config"
    config_path.write_text("[profile a]\n[profile b]\nregion = eu-west-1\n")
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)

    assert profile_session(config_path, "a").region_name == "us-east-1"
    assert profile_session(config_path, "b").region_name == "eu-west-1"
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    assert profile_session(config_path, "a").region_name == "ap-southeast-2"


def test_web_identity_runtime_gets_a_generated_root_profile(tmp_path):
    token = tmp_path / "token"
    token.write_text("token-that-must-not-be-copied")
    config_path = generate(
        tmp_path,
        runtime_source=RuntimeSource(
            profile_name="openhound-runtime-web-identity",
            web_identity_role_arn="arn:aws:iam::999999999999:role/Runtime",
            web_identity_token_file=str(token),
        ),
    )
    config = read_config(config_path)

    root = config["profile openhound-runtime-web-identity"]
    assert root["web_identity_token_file"] == str(token)
    assert COLLECT_KEY not in root
    assert config["profile openhound-management"]["source_profile"] == (
        "openhound-runtime-web-identity"
    )
    assert "token-that-must-not-be-copied" not in config_path.read_text()


def test_generated_config_never_copies_static_credentials(tmp_path):
    config_path = generate(
        tmp_path,
        runtime_source=RuntimeSource(profile_name="keys"),
        source_profile_configs={
            "keys": {
                "aws_access_key_id": "AKIA-not-copied",
                "aws_secret_access_key": "secret-not-copied",
                "aws_session_token": "token-not-copied",
                "region": "us-west-2",
            }
        },
    )

    text = config_path.read_text()
    assert "not-copied" not in text
    assert read_config(config_path)["profile keys"]["region"] == "us-west-2"


def test_existing_generated_config_is_backed_up_before_regeneration(tmp_path):
    first = generate(
        tmp_path, runtime_source=RuntimeSource(credential_source="Environment")
    )
    first.write_text(first.read_text() + "# operator note\n")

    generate(tmp_path, runtime_source=RuntimeSource(credential_source="Environment"))

    backups = list(first.parent.glob("config.*.bak"))
    assert len(backups) == 1
    assert "# operator note" in backups[0].read_text()


def test_generated_config_refuses_to_overwrite_user_aws_config(tmp_path):
    with pytest.raises(ValueError, match="separate from user AWS files"):
        generate(
            tmp_path,
            runtime_source=RuntimeSource(credential_source="Environment"),
            protected_config_paths=(tmp_path / "generated" / "config",),
        )


def test_boto3_loads_the_generated_chain_as_refreshable_assume_role(
    tmp_path, monkeypatch
):
    token = tmp_path / "token"
    token.write_text("token")
    config_path = generate(
        tmp_path,
        runtime_source=RuntimeSource(
            profile_name="openhound-runtime-web-identity",
            web_identity_role_arn="arn:aws:iam::999999999999:role/Runtime",
            web_identity_token_file=str(token),
        ),
    )
    (tmp_path / "credentials").write_text("")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    for profile in ("openhound-management", f"openhound-account-{MEMBER}"):
        session = profile_session(
            config_path, profile, credentials_file=str(tmp_path / "credentials")
        )
        resolved = session.get_credentials()
        assert isinstance(resolved, DeferredRefreshableCredentials)
        assert resolved.method == "assume-role"
        assert session.region_name == "us-east-1"


def test_boto3_resolves_environment_source_for_generated_profiles(
    tmp_path, monkeypatch
):
    config_path = generate(
        tmp_path, runtime_source=RuntimeSource(credential_source="Environment")
    )
    (tmp_path / "credentials").write_text("")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA0000000000000000")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    session = profile_session(
        config_path,
        f"openhound-account-{MEMBER}",
        credentials_file=str(tmp_path / "credentials"),
    )

    resolved = session.get_credentials()
    assert isinstance(resolved, DeferredRefreshableCredentials)
    assert resolved.method == "assume-role"


@pytest.mark.parametrize("member_role_source", ["source", "management"])
@pytest.mark.parametrize(
    "root",
    [
        RuntimeSource(credential_source="Environment"),
        RuntimeSource(credential_source="Ec2InstanceMetadata"),
        RuntimeSource(credential_source="EcsContainer"),
        RuntimeSource(profile_name="tooling"),
        RuntimeSource(
            profile_name="openhound-runtime-web-identity",
            web_identity_role_arn="arn:aws:iam::999999999999:role/Runtime",
            web_identity_token_file="/runtime/token",
        ),
    ],
)
def test_explicit_member_path_uses_configured_root(tmp_path, member_role_source, root):
    config = read_config(
        generate(tmp_path, runtime_source=root, member_role_source=member_role_source)
    )
    member = config[f"profile openhound-account-{MEMBER}"]
    if member_role_source == "management":
        assert member["source_profile"] == "openhound-management"
        assert "credential_source" not in member
    elif root.profile_name:
        assert member["source_profile"] == root.profile_name
        assert "credential_source" not in member
    else:
        assert member["credential_source"] == root.credential_source
        assert "source_profile" not in member


@pytest.mark.parametrize(
    "root",
    [
        RuntimeSource(credential_source="Ec2InstanceMetadata"),
        RuntimeSource(credential_source="EcsContainer"),
        RuntimeSource(profile_name="management"),
        RuntimeSource(
            profile_name="openhound-runtime-web-identity",
            web_identity_role_arn=f"arn:aws:iam::{MANAGEMENT}:role/Runtime",
            web_identity_token_file="/runtime/token",
        ),
    ],
)
def test_member_paths_write_identical_configs_without_management_hop(tmp_path, root):
    source = generate(
        tmp_path / "source",
        runtime_source=root,
        management_role_name=None,
        member_role_source="source",
    ).read_text()
    management = generate(
        tmp_path / "management",
        runtime_source=root,
        management_role_name=None,
        member_role_source="management",
    ).read_text()
    assert source == management


def test_atomic_config_cleanup_preserves_replace_failure(tmp_path, monkeypatch):
    from pathlib import Path

    original_unlink = Path.unlink

    def replace(self, target):
        raise PermissionError("replace-primary")

    def unlink(self, *args, **kwargs):
        if self.name.startswith(".config-"):
            raise OSError("cleanup-secondary")
        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "replace", replace)
    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(PermissionError, match="replace-primary"):
        generate(
            tmp_path,
            runtime_source=RuntimeSource(credential_source="Ec2InstanceMetadata"),
        )
