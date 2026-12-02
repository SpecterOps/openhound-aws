import configparser
from types import SimpleNamespace

import pytest
import typer
from botocore.exceptions import ClientError
from openhound.core.app import Contract
from openhound.core.progress import Progress

import openhound_aws.source as source_module
import openhound_aws.survey as survey_module
from openhound_aws.main import app
from openhound_aws.survey import SurveyError, SurveySettings, survey_organization

MANAGEMENT = "111111111111"
SOURCE = "999999999999"


class FakeSTS:
    def __init__(self, arn: str, assume_error: str | None = None) -> None:
        self.arn = arn
        self.assume_error = assume_error

    def get_caller_identity(self) -> dict:
        return {"Arn": self.arn, "Account": self.arn.split(":")[4]}


class FakeOrganizations:
    def __init__(self, accounts: list[dict]) -> None:
        self.accounts = accounts

    def get_paginator(self, name: str):
        assert name == "list_accounts"
        return SimpleNamespace(paginate=lambda: [{"Accounts": self.accounts}])


class FakeSession:
    def __init__(
        self, arn: str, method: str, accounts: list[dict] | None = None, profile=None
    ):
        self.sts = FakeSTS(arn)
        self.organizations = FakeOrganizations(accounts or [])
        self.region_name = "us-east-1"
        self.profile_name = profile
        self._method = method

    def get_credentials(self):
        return SimpleNamespace(method=self._method)

    def client(self, service_name: str, **kwargs):
        return {"sts": self.sts, "organizations": self.organizations}[service_name]


ACCOUNTS = [
    {"Id": MANAGEMENT, "Name": "Management", "Status": "ACTIVE"},
    {"Id": "222222222222", "Name": "Production", "Status": "ACTIVE"},
    {"Id": "333333333333", "Name": "Closed", "Status": "SUSPENDED"},
]


@pytest.fixture
def isolated_aws(tmp_path, monkeypatch):
    config = tmp_path / "user-config"
    config.write_text("")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv(
        "AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "user-credentials")
    )
    monkeypatch.delenv("AWS_ROLE_ARN", raising=False)
    monkeypatch.delenv("AWS_WEB_IDENTITY_TOKEN_FILE", raising=False)
    return config


def settings(tmp_path, **kwargs) -> SurveySettings:
    values = {
        "management_account_id": MANAGEMENT,
        "member_role_source": "management",
        "collector_assumed_role_name": "OrganizationAccountAccessRole",
        "management_role_name": "CollectorRole",
        "collector_assumed_role_session_name": "openhound-test",
        "output_directory": tmp_path / "generated",
    }
    values.update(kwargs)
    return SurveySettings(**values)


def read(path):
    config = configparser.RawConfigParser()
    config.read(path)
    return config


def install(monkeypatch, source: FakeSession, management: FakeSession | None = None):
    calls: list[tuple] = []

    def fake_assume(src, cfg, account_id, role_name):
        calls.append((account_id, role_name))
        if management is None:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole")
        return management

    monkeypatch.setattr(survey_module, "_source_session", lambda *a, **k: source)
    monkeypatch.setattr(survey_module, "_assume_role", fake_assume)
    return calls


def test_runtime_identity_assumes_management_role_and_chains_members(
    tmp_path, monkeypatch, isolated_aws
):
    source = FakeSession(
        f"arn:aws:sts::{SOURCE}:assumed-role/OpenHoundCollectorRole/eks-pod",
        "container-role",
    )
    calls = install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))

    config = read(survey_organization(settings(tmp_path)))

    assert calls == [(MANAGEMENT, "CollectorRole")]
    management = config["profile openhound-management"]
    assert management["role_arn"] == f"arn:aws:iam::{MANAGEMENT}:role/CollectorRole"
    assert management["credential_source"] == "EcsContainer"
    assert management["bloodhound_organization_management"] == "true"
    member = config["profile openhound-account-222222222222"]
    assert member["role_arn"] == (
        "arn:aws:iam::222222222222:role/OrganizationAccountAccessRole"
    )
    assert member["source_profile"] == "openhound-management"
    assert member["role_session_name"] == "openhound-test"
    assert "profile openhound-account-333333333333" not in config


def test_source_that_already_is_the_management_role_is_not_assumed_again(
    tmp_path, monkeypatch, isolated_aws
):
    isolated_aws.write_text(
        "[profile management]\n"
        f"role_arn = arn:aws:iam::{MANAGEMENT}:role/CollectorRole\n"
        "credential_source = EcsContainer\n"
    )
    source = FakeSession(
        f"arn:aws:sts::{MANAGEMENT}:assumed-role/CollectorRole/openhound-management",
        "assume-role",
        ACCOUNTS,
        profile="management",
    )
    calls = install(monkeypatch, source)

    config = read(
        survey_organization(settings(tmp_path, collector_profile_name="management"))
    )

    assert calls == []
    assert "profile openhound-management" not in config
    management = config["profile management"]
    assert management["credential_source"] == "EcsContainer"
    assert management["bloodhound_collect"] == "true"
    assert management["bloodhound_organization_management"] == "true"
    assert config["profile openhound-account-222222222222"]["source_profile"] == (
        "management"
    )


def test_management_role_defaults_to_the_collector_assumed_role(
    tmp_path, monkeypatch, isolated_aws
):
    source = FakeSession(f"arn:aws:iam::{SOURCE}:user/collector", "env")
    calls = install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))

    config = read(survey_organization(settings(tmp_path, management_role_name=None)))

    assert calls == [(MANAGEMENT, "OrganizationAccountAccessRole")]
    assert config["profile openhound-management"]["role_arn"].endswith(
        ":role/OrganizationAccountAccessRole"
    )


def test_same_role_name_in_another_account_still_assumes_the_management_role(
    tmp_path, monkeypatch, isolated_aws
):
    source = FakeSession(f"arn:aws:sts::{SOURCE}:assumed-role/CollectorRole/x", "env")
    calls = install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))

    survey_organization(settings(tmp_path))

    assert calls == [(MANAGEMENT, "CollectorRole")]


def test_management_authentication_failure_stops_before_writing_a_config(
    tmp_path, monkeypatch, isolated_aws
):
    source = FakeSession(f"arn:aws:sts::{SOURCE}:assumed-role/Pod/x", "container-role")
    install(monkeypatch, source, management=None)

    with pytest.raises(SurveyError, match="AccessDenied") as error:
        survey_organization(settings(tmp_path))

    assert "CollectorRole" in str(error.value)
    assert "the runtime identity" in str(error.value)
    assert not (tmp_path / "generated" / "config").exists()


def test_collect_stops_with_an_error_when_the_survey_cannot_authenticate(
    tmp_path, monkeypatch, caplog
):
    def failing_source(**kwargs):
        raise SurveyError("Cannot survey the AWS organization: AccessDenied")

    monkeypatch.setattr(source_module, "source", failing_source)

    with pytest.raises(typer.Exit) as stopped:
        app.collector(
            output_path=tmp_path,
            resources=None,
            progress=Progress.log,
            tables_contract=Contract.evolve,
            columns_contract=Contract.evolve,
            data_type_contract=Contract.discard_row,
        )

    assert stopped.value.exit_code == 1
    assert "Cannot survey the AWS organization" in caplog.text


@pytest.mark.parametrize(
    ("service", "caller"),
    [
        ("iam", "user/collector"),
        ("iam", "role/Other"),
        ("sts", "assumed-role/Other/session"),
    ],
)
@pytest.mark.parametrize("explicit_role", [None, "CollectorRole"])
def test_management_account_match_respects_explicit_role(
    tmp_path, monkeypatch, isolated_aws, service, caller, explicit_role
):
    source = FakeSession(
        f"arn:aws:{service}::{MANAGEMENT}:{caller}", "container-role", ACCOUNTS
    )
    calls = install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))
    config = read(
        survey_organization(settings(tmp_path, management_role_name=explicit_role))
    )
    if explicit_role:
        assert calls == [(MANAGEMENT, "CollectorRole")]
        assert "role_arn" in config["profile openhound-management"]
    else:
        assert calls == []
        assert "role_arn" not in config["profile openhound-management"]


@pytest.mark.parametrize(
    ("method", "directive"),
    [
        ("env", "credential_source = Environment"),
        ("iam-role", "credential_source = Ec2InstanceMetadata"),
        ("container-role", "credential_source = EcsContainer"),
        (
            "assume-role-with-web-identity",
            "source_profile = openhound-runtime-web-identity",
        ),
    ],
)
@pytest.mark.parametrize("member_role_source", ["source", "management"])
def test_survey_logs_resolved_provider_and_written_directive(
    tmp_path, monkeypatch, isolated_aws, caplog, method, directive, member_role_source
):
    caplog.set_level("INFO")
    token = tmp_path / "token"
    token.write_text("private-token")
    if method == "assume-role-with-web-identity":
        monkeypatch.setenv("AWS_ROLE_ARN", f"arn:aws:iam::{SOURCE}:role/Runtime")
        monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token))
    source = FakeSession(f"arn:aws:sts::{SOURCE}:assumed-role/Runtime/session", method)
    install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))
    path = survey_organization(
        settings(tmp_path, member_role_source=member_role_source)
    )
    assert f"member_role_source = {member_role_source}" in caplog.text
    assert method in caplog.text
    assert directive in caplog.text
    assert directive in path.read_text()
    assert "private-token" not in caplog.text


def test_source_config_file_copies_chain_and_sso_without_keys(
    tmp_path, monkeypatch, isolated_aws
):
    mounted = tmp_path / "mounted-config"
    mounted.write_text(
        f"[profile starting]\nrole_arn = arn:aws:iam::{SOURCE}:role/Hub\nsource_profile = sso\n"
        "[profile sso]\nsso_session = corp\nsso_account_id = 999999999999\n"
        "aws_access_key_id = private-key\naws_secret_access_key = private-secret\n"
        "[sso-session corp]\nsso_start_url = https://example.com/start\nsso_region = us-east-1\n"
    )
    before = mounted.read_bytes()
    source = FakeSession(
        f"arn:aws:sts::{SOURCE}:assumed-role/Hub/session",
        "assume-role",
        profile="starting",
    )
    install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))
    path = survey_organization(
        settings(
            tmp_path, collector_profile_name="starting", source_config_file=str(mounted)
        )
    )
    config = read(path)
    assert config["profile starting"]["source_profile"] == "sso"
    assert config["profile sso"]["sso_session"] == "corp"
    assert config["sso-session corp"]["sso_region"] == "us-east-1"
    assert "private-" not in path.read_text()
    assert mounted.read_bytes() == before


def test_source_session_uses_mounted_config(tmp_path, isolated_aws, monkeypatch):
    mounted = tmp_path / "mounted-config"
    mounted.write_text(
        "[profile starting]\ncredential_process = /operator/credentials\nregion = eu-west-2\n"
    )
    session = survey_module._source_session(
        settings(
            tmp_path, collector_profile_name="starting", source_config_file=str(mounted)
        ),
        "default_chain",
    )
    assert session.region_name == "eu-west-2"
    assert (
        session._session.full_config["profiles"]["starting"]["credential_process"]
        == "/operator/credentials"
    )


def test_survey_refuses_to_overwrite_source_config(tmp_path, monkeypatch, isolated_aws):
    generated = tmp_path / "generated"
    generated.mkdir()
    mounted = generated / "config"
    mounted.write_text(
        "[profile starting]\ncredential_process = /operator/credentials\n"
    )
    before = mounted.read_bytes()
    install(
        monkeypatch,
        FakeSession(
            f"arn:aws:iam::{SOURCE}:user/start", "custom-process", profile="starting"
        ),
        FakeSession("unused", "env", ACCOUNTS),
    )
    with pytest.raises(SurveyError, match="separate from user AWS files"):
        survey_organization(
            settings(
                tmp_path,
                collector_profile_name="starting",
                source_config_file=str(mounted),
            )
        )
    assert mounted.read_bytes() == before


@pytest.mark.parametrize("member_role_source", ["source", "management"])
def test_environment_management_identity_names_credentials_file_workaround(
    tmp_path, monkeypatch, isolated_aws, member_role_source
):
    source = FakeSession(f"arn:aws:iam::{MANAGEMENT}:user/ci", "env", ACCOUNTS)
    calls = install(monkeypatch, source)
    with pytest.raises(SurveyError, match="credentials_file.*collector_profile_name"):
        survey_organization(
            settings(
                tmp_path,
                management_role_name=None,
                member_role_source=member_role_source,
            )
        )
    assert calls == []
    assert not (tmp_path / "generated" / "config").exists()


def test_named_profile_wins_over_runtime_irsa_environment(
    tmp_path, monkeypatch, isolated_aws, caplog
):
    caplog.set_level("INFO")
    token = tmp_path / "token"
    token.write_text("token")
    monkeypatch.setenv("AWS_ROLE_ARN", f"arn:aws:iam::{SOURCE}:role/Runtime")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token))
    isolated_aws.write_text(
        "[profile operator]\ncredential_process = /operator/credentials\n"
    )
    source = FakeSession(
        f"arn:aws:sts::{SOURCE}:assumed-role/Hub/session",
        "custom-process",
        profile="operator",
    )
    install(monkeypatch, source, FakeSession("unused", "env", ACCOUNTS))
    config = read(
        survey_organization(settings(tmp_path, collector_profile_name="operator"))
    )
    assert config["profile openhound-management"]["source_profile"] == "operator"
    assert "profile openhound-runtime-web-identity" not in config
    assert (
        "custom-process" in caplog.text and "source_profile = operator" in caplog.text
    )


def test_web_identity_bootstrap_refuses_to_overwrite_source_input(
    tmp_path, isolated_aws, monkeypatch
):
    directory = tmp_path / "generated"
    directory.mkdir()
    mounted = directory / ".bootstrap-config"
    mounted.write_text("operator input")
    token = tmp_path / "token"
    token.write_text("token")
    monkeypatch.setenv("AWS_ROLE_ARN", f"arn:aws:iam::{SOURCE}:role/Runtime")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token))
    with pytest.raises(SurveyError, match="separate from user AWS files"):
        survey_module._source_session(
            settings(tmp_path, source_config_file=str(mounted)), "web_identity"
        )
    assert mounted.read_text() == "operator input"


@pytest.mark.parametrize("phase", ["assume", "first_page", "later_page"])
def test_real_collection_cli_survey_denials_are_fatal(
    phase, tmp_path, monkeypatch, isolated_aws, caplog
):
    from openhound.main import app as cli_app
    from typer.testing import CliRunner

    source = FakeSession(f"arn:aws:sts::{SOURCE}:assumed-role/Pod/x", "container-role")
    management = FakeSession("unused", "env", ACCOUNTS)
    install(monkeypatch, source, None if phase == "assume" else management)

    def pages():
        if phase == "later_page":
            yield {"Accounts": ACCOUNTS}
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "survey-secret"}},
            "ListAccounts",
        )

    if phase != "assume":
        management.organizations.get_paginator = lambda name: SimpleNamespace(
            paginate=pages
        )
    for name, value in {
        "MANAGEMENT_ACCOUNT_ID": MANAGEMENT,
        "COLLECTOR_ASSUMED_ROLE_NAME": "CollectorRole",
        "MEMBER_ROLE_SOURCE": "management",
    }.items():
        monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__" + name, value)

    def no_collection(*args, **kwargs):
        pytest.fail("collection must not start after a survey denial")

    monkeypatch.setattr(source_module.AWSAuth, "load", no_collection)
    result = CliRunner().invoke(cli_app, ["collect", "aws", str(tmp_path / "raw")])
    assert result.exit_code == 1
    assert "AccessDenied" in caplog.text
    assert "survey-secret" not in caplog.text + result.output
    assert "AWS failed collection calls:" not in caplog.text
