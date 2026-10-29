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
