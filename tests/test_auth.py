import ast
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from dlt.common.configuration.resolve import initialize_credentials

import openhound_aws
import openhound_aws.auth as auth_module
import openhound_aws.source as source_module
from openhound_aws.auth import (
    AWSAuth,
    AWSCredentials,
    CollectionAuthenticationError,
    ConfigurationError,
)
from openhound_aws.configure import generated_config_file
from openhound_aws.resources.account import accounts
from openhound_aws.source import resolve_aws_config_file
from openhound_aws.survey import SurveyOnly

MANAGEMENT = "111111111111"
MEMBER = "222222222222"
OTHER = "333333333333"

CONFIG = f"""
[profile openhound-management]
role_arn = arn:aws:iam::{MANAGEMENT}:role/CollectorRole
credential_source = EcsContainer
bloodhound_collect = true
bloodhound_organization_management = true

[profile openhound-account-{MEMBER}]
role_arn = arn:aws:iam::{MEMBER}:role/OrganizationAccountAccessRole
source_profile = openhound-management
bloodhound_collect = true

[profile openhound-account-{OTHER}]
role_arn = arn:aws:iam::{OTHER}:role/OrganizationAccountAccessRole
source_profile = openhound-management
bloodhound_collect = yes

[profile not-collected]
role_arn = arn:aws:iam::444444444444:role/Other
source_profile = openhound-management
"""


class FakeOrganizations:
    def __init__(self, accounts: list[dict]) -> None:
        self.accounts = accounts
        self.error: ClientError | None = None

    def get_paginator(self, name: str):
        def paginate():
            if self.error is not None:
                raise self.error
            return [{"Accounts": self.accounts}]

        return SimpleNamespace(paginate=paginate)


class FakeSession:
    def __init__(self, account: str | Exception, org_accounts: list[dict]) -> None:
        self.account = account
        self.region_name = "us-east-1"
        self.organizations = FakeOrganizations(org_accounts)

    def client(self, service_name: str, **kwargs):
        if service_name == "organizations":
            return self.organizations
        account = self.account

        def get_caller_identity():
            if isinstance(account, Exception):
                raise account
            return {"Account": account}

        return SimpleNamespace(get_caller_identity=get_caller_identity)


def denied() -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied"}}, "GetCallerIdentity")


@pytest.fixture
def config_file(tmp_path) -> Path:
    path = tmp_path / "config"
    path.write_text(CONFIG)
    return path


@pytest.fixture
def opened(monkeypatch):
    """Map profile name -> account id (or exception) for profile_session."""
    profiles: dict[str, str | Exception] = {
        "openhound-management": MANAGEMENT,
        f"openhound-account-{MEMBER}": MEMBER,
        f"openhound-account-{OTHER}": OTHER,
    }
    calls: list[str] = []
    org_accounts = [
        {"Id": MANAGEMENT, "Name": "Management", "Arn": f"arn:org/{MANAGEMENT}"},
        {"Id": MEMBER, "Name": "Production", "Arn": f"arn:org/{MEMBER}"},
        {"Id": OTHER, "Name": "Development", "Arn": f"arn:org/{OTHER}"},
    ]

    def fake_profile_session(config_file, profile_name, **kwargs):
        calls.append(profile_name)
        return FakeSession(profiles[profile_name], org_accounts)

    monkeypatch.setattr(auth_module, "profile_session", fake_profile_session)
    return SimpleNamespace(profiles=profiles, calls=calls)


def test_collects_every_marked_profile_with_management_first(config_file, opened):
    auth = AWSAuth(config_file)

    assert [ctx.account_id for ctx in auth.contexts] == [MANAGEMENT, MEMBER, OTHER]
    assert auth.management_ctx.profile_name == "openhound-management"
    assert auth.organization_ctx is auth.management_ctx
    assert auth[MEMBER].profile_name == f"openhound-account-{MEMBER}"
    assert "not-collected" not in opened.calls


def test_construction_does_not_open_sessions(config_file, opened):
    AWSAuth(config_file)

    assert opened.calls == []


def test_member_authentication_failure_skips_only_that_account(
    config_file, opened, caplog
):
    opened.profiles[f"openhound-account-{MEMBER}"] = denied()
    caplog.set_level(logging.WARNING)
    auth = AWSAuth(config_file)

    assert [ctx.account_id for ctx in auth.contexts] == [MANAGEMENT, OTHER]
    assert auth.context_for_account(MEMBER) is None
    [record] = [r for r in caplog.records if "Skipping AWS profile" in r.message]
    assert record.levelno == logging.ERROR
    assert f"openhound-account-{MEMBER}" in record.message
    assert "AccessDenied" in record.message


def test_management_authentication_failure_continues_without_organization_data(
    config_file, opened, caplog
):
    opened.profiles["openhound-management"] = denied()
    caplog.set_level(logging.WARNING)
    auth = AWSAuth(config_file)

    assert [ctx.account_id for ctx in auth.contexts] == [MEMBER, OTHER]
    assert auth.organization_ctx is None
    [record] = [r for r in caplog.records if "Skipping AWS profile" in r.message]
    assert record.levelno == logging.ERROR
    assert "openhound-management" in record.message
    assert "AWS Organizations data is not collected" in record.message


def test_collection_fails_when_no_profile_authenticates(config_file, opened):
    for profile in opened.profiles:
        opened.profiles[profile] = denied()

    with pytest.raises(CollectionAuthenticationError, match="could authenticate"):
        AWSAuth(config_file).load()


def test_second_profile_for_the_same_account_is_skipped(tmp_path, opened, caplog):
    path = tmp_path / "config"
    path.write_text(
        CONFIG + f"\n[profile duplicate]\nrole_arn = arn:aws:iam::{MEMBER}:role/X\n"
        "source_profile = openhound-management\nbloodhound_collect = true\n"
    )
    opened.profiles["duplicate"] = MEMBER
    caplog.set_level(logging.WARNING)

    auth = AWSAuth(path)

    assert [ctx.account_id for ctx in auth.contexts] == [MANAGEMENT, MEMBER, OTHER]
    assert "already collected" in caplog.text


def test_config_without_a_management_marker_collects_no_organization_data(
    tmp_path, opened
):
    path = tmp_path / "config"
    path.write_text(CONFIG.replace("bloodhound_organization_management = true\n", ""))

    auth = AWSAuth(path)
    rows = list(accounts.__wrapped__(auth))

    assert auth.organization_ctx is None
    assert rows == [
        {"AccountId": MANAGEMENT},
        {"AccountId": MEMBER},
        {"AccountId": OTHER},
    ]


def test_accounts_take_names_and_arns_from_organizations(config_file, opened):
    rows = list(accounts.__wrapped__(AWSAuth(config_file)))

    assert rows[0] == {
        "AccountId": MANAGEMENT,
        "Arn": f"arn:org/{MANAGEMENT}",
        "Name": "Management",
    }
    assert [row["Name"] for row in rows] == ["Management", "Production", "Development"]


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        ("[profile a]\nregion = us-east-1\n", "No profile"),
        (
            (
                "[profile a]\nbloodhound_collect = true\n"
                "bloodhound_organization_management = true\n"
                "[profile b]\nbloodhound_collect = true\n"
                "bloodhound_organization_management = true\n"
            ),
            "More than one profile",
        ),
    ],
)
def test_invalid_configs_are_rejected(tmp_path, opened, contents, message):
    path = tmp_path / "config"
    path.write_text(contents)

    with pytest.raises(CollectionAuthenticationError, match=message):
        AWSAuth(path).load()


def test_missing_config_file_is_rejected(tmp_path):
    with pytest.raises(CollectionAuthenticationError, match="does not exist"):
        AWSAuth(tmp_path / "missing").load()


def test_dlt_resolves_the_credentials_section() -> None:
    credentials = initialize_credentials(
        AWSCredentials,
        {
            "management_account_id": MANAGEMENT,
            "member_role_source": "source",
            "management_role_name": "CollectorRole",
            "collector_assumed_role_name": "OrganizationAccountAccessRole",
        },
    )

    assert isinstance(credentials, AWSCredentials)
    credentials.validate()


@pytest.mark.parametrize(
    ("values", "message"),
    [
        (
            {"aws_config_file": "/c", "profile_name": "x"},
            "profile_name -> collector_profile_name",
        ),
        (
            {"aws_config_file": "/c", "org_role_name": "x"},
            "collector_assumed_role_name",
        ),
        ({"aws_config_file": "/c", "region_name": "us-east-1"}, "every enabled region"),
        ({"aws_config_file": "/c", "source_account": "1"}, "source_account"),
        (
            {"aws_config_file": "/c", "include_management_account": False},
            "always collected",
        ),
        ({}, "Set aws_config_file"),
        (
            {"management_account_id": MANAGEMENT, "member_role_source": "source"},
            "collector_assumed_role_name is required",
        ),
    ],
)
def test_invalid_credential_sections_are_rejected(values, message):
    with pytest.raises(ConfigurationError, match=message):
        AWSCredentials(**values).validate()


def test_operator_config_file_is_used_without_a_survey(tmp_path, monkeypatch):
    monkeypatch.setattr(
        source_module, "survey_organization", lambda settings: pytest.fail("surveyed")
    )
    credentials = AWSCredentials(aws_config_file=str(tmp_path / "operator"))

    assert resolve_aws_config_file(credentials, survey=True) == tmp_path / "operator"


def test_collect_surveys_when_no_config_file_is_set(tmp_path, monkeypatch):
    seen = []

    def fake_survey(settings):
        seen.append(settings)
        return tmp_path / "surveyed"

    monkeypatch.setattr(source_module, "survey_organization", fake_survey)
    credentials = AWSCredentials(
        management_account_id=MANAGEMENT,
        member_role_source="source",
        collector_assumed_role_name="OrganizationAccountAccessRole",
        collector_profile_name="tooling",
        source_config_file="/mounted/config",
    )

    assert resolve_aws_config_file(credentials, survey=True) == tmp_path / "surveyed"
    assert seen[0].management_account_id == MANAGEMENT
    assert seen[0].effective_management_role_name == "OrganizationAccountAccessRole"
    assert seen[0].collector_profile_name == "tooling"
    assert seen[0].source_config_file == "/mounted/config"
    assert seen[0].member_role_source == "source"
    assert seen[0].runtime_auth_mode == "auto"
    assert seen[0].collector_assumed_role_session_name == "openhound-aws-collection"


def test_survey_only_stops_after_writing_the_config(tmp_path, monkeypatch):
    monkeypatch.setattr(
        source_module, "survey_organization", lambda settings: tmp_path / "surveyed"
    )
    credentials = AWSCredentials(
        management_account_id=MANAGEMENT,
        member_role_source="source",
        collector_assumed_role_name="OrganizationAccountAccessRole",
        survey_only=True,
    )

    with pytest.raises(SurveyOnly, match="surveyed"):
        resolve_aws_config_file(credentials, survey=True)


def test_convert_reads_the_survey_output_without_surveying(monkeypatch):
    monkeypatch.setattr(
        source_module, "survey_organization", lambda settings: pytest.fail("surveyed")
    )
    credentials = AWSCredentials(
        management_account_id=MANAGEMENT,
        member_role_source="source",
        collector_assumed_role_name="OrganizationAccountAccessRole",
    )

    assert resolve_aws_config_file(credentials, survey=False) == generated_config_file()


@pytest.mark.parametrize(
    "code",
    ["AccessDeniedException", "InvalidSignatureException", "ThrottlingException"],
)
def test_account_name_failures_preserve_accounts_with_unknown_names(
    config_file, opened, code, caplog
):
    auth = AWSAuth(config_file)
    auth.management_ctx.session.organizations.error = ClientError(
        {"Error": {"Code": code}}, "ListAccounts"
    )

    rows = list(accounts.__wrapped__(auth))

    assert [row["AccountId"] for row in rows] == [MANAGEMENT, MEMBER, OTHER]
    assert all(row["CollectionPartial"] for row in rows)
    assert all(
        row["UnknownAttributes"] == ["organization_account_name"] for row in rows
    )
    assert "collection is partial" in caplog.text
    assert code in caplog.text and "organizations:ListAccounts" in caplog.text


def test_dlt_resolves_settings_from_a_legacy_credentials_section(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(tmp_path / "c")
    )
    assert source_module.source() is not None

    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__PROFILE_NAME", "management")
    with pytest.raises(ConfigurationError, match="profile_name"):
        source_module.source()


def test_collection_modules_do_not_import_the_survey_stage():
    # source.py and main.py are the orchestration point: dlt resolves the
    # credentials section only inside the source function, so source.py
    # selects the stage. Everything that collects must stay survey-free.
    package = Path(openhound_aws.__file__).parent
    modules = [package / "auth.py", *sorted((package / "resources").glob("*.py"))]
    for module in modules:
        tree = ast.parse(module.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported = node.module or ""
            elif isinstance(node, ast.Import):
                imported = ",".join(alias.name for alias in node.names)
            else:
                continue
            assert "survey" not in imported, f"{module.name} imports {imported}"


@pytest.mark.parametrize("budget", [None, 7])
def test_adaptive_retries_reach_client_from_source(tmp_path, monkeypatch, budget):
    """Exercise source -> auth -> SDK session -> real botocore client config."""
    from botocore.client import BaseClient

    path = tmp_path / "config"
    path.write_text(
        "[profile sample]\nbloodhound_collect = true\n"
        "aws_access_key_id = testing\naws_secret_access_key = testing\n"
        "region = us-east-1\n"
    )
    configs = []

    def api_call(client, operation, params):
        assert operation == "GetCallerIdentity"
        configs.append(client.meta.config.retries)
        return {"Account": MANAGEMENT}

    monkeypatch.setattr(BaseClient, "_make_api_call", api_call)
    collection = source_module.source(
        credentials=AWSCredentials(aws_config_file=str(path)),
        **({} if budget is None else {"max_attempts": budget}),
    )
    assert list(collection.resources["accounts"])
    assert configs == [
        {"mode": "adaptive", "total_max_attempts": (11 if budget is None else 8)}
    ]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("management_account_id", MANAGEMENT),
        ("management_role_name", "Role"),
        ("collector_assumed_role_name", "Role"),
        ("collector_assumed_role_session_name", "session"),
        ("collector_profile_name", "source"),
        ("source_config_file", "/input"),
        ("member_role_source", "source"),
        ("survey_only", False),
        ("runtime_auth_mode", "auto"),
    ],
)
def test_finished_config_rejects_each_explicit_survey_setting(key, value):
    credentials = initialize_credentials(
        AWSCredentials, {"aws_config_file": "/c", key: value}
    )
    with pytest.raises(ConfigurationError, match=key):
        credentials.validate()


def test_finished_config_accepts_absent_survey_defaults():
    initialize_credentials(AWSCredentials, {"aws_config_file": "/c"}).validate()


@pytest.mark.parametrize("member_role_source", [None, "auto", "invalid"])
def test_survey_requires_an_explicit_member_path(member_role_source):
    credentials = initialize_credentials(
        AWSCredentials,
        {
            "management_account_id": MANAGEMENT,
            "collector_assumed_role_name": "Role",
            "member_role_source": member_role_source,
        },
    )
    with pytest.raises(
        ConfigurationError, match="member_role_source.*source.*management"
    ):
        credentials.validate()


def test_finished_config_lists_all_conflicting_keys():
    with pytest.raises(ConfigurationError) as error:
        AWSCredentials(
            aws_config_file="/c",
            management_account_id=MANAGEMENT,
            collector_profile_name="source",
            runtime_auth_mode="auto",
            survey_only=False,
        ).validate()
    for key in (
        "management_account_id",
        "collector_profile_name",
        "runtime_auth_mode",
        "survey_only",
    ):
        assert key in str(error.value)


@pytest.mark.parametrize(
    ("key", "value"), [("runtime_auth_mode", "auto"), ("survey_only", "false")]
)
def test_explicit_environment_settings_conflict_through_dlt(monkeypatch, key, value):
    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", "/c")
    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__" + key.upper(), value)
    with pytest.raises(ConfigurationError, match=key):
        source_module.source()


def test_summary_retains_accounts_and_skip_reasons(config_file, opened, caplog):
    opened.profiles[f"openhound-account-{MEMBER}"] = denied()
    caplog.set_level(logging.INFO)
    auth = AWSAuth(config_file)
    auth.load()
    assert "AWS collection summary" not in caplog.text
    auth.log_summary()
    records = [
        r.message for r in caplog.records if "AWS collection summary" in r.message
    ]
    assert len(records) == 1
    assert f"collected: {MANAGEMENT}, {OTHER}" in records[0]
    assert MEMBER in records[0] and "AccessDenied" in records[0]
    assert f"openhound-account-{MEMBER}" in records[0]


def test_summary_does_not_invent_account_ids_for_failed_profiles(
    tmp_path, opened, caplog
):
    config = tmp_path / "config"
    config.write_text(
        CONFIG
        + "\n[profile unknown]\nbloodhound_collect = true\ncredential_process = /operator/credentials\n"
    )
    opened.profiles["unknown"] = denied()
    caplog.set_level(logging.INFO)
    auth = AWSAuth(config)
    auth.load()
    auth.log_summary()
    summary = next(
        r.message for r in caplog.records if "AWS collection summary" in r.message
    )
    assert "unknown (AccessDenied)" in summary


@pytest.mark.parametrize("fails", [False, True])
def test_collect_logs_one_summary_after_pipeline_returns(
    config_file, opened, caplog, tmp_path, monkeypatch, fails
):
    from openhound.core.app import Contract
    from openhound.core.collect import Collector
    from openhound.core.progress import Progress

    from openhound_aws.main import app

    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(config_file))
    opened.profiles[f"openhound-account-{MEMBER}"] = denied()
    caplog.set_level(logging.INFO)
    events = []
    load_info = SimpleNamespace(load_packages=[])

    def run(pipeline, source):
        assert "AWS collection summary" not in caplog.text
        assert source.resources["accounts"] is not None
        events.append("collected")
        if fails:
            raise RuntimeError("pipeline failed")
        return load_info

    monkeypatch.setattr(Collector, "run", run)

    def collect():
        return app.collector(
            output_path=tmp_path,
            resources=None,
            progress=Progress.log,
            tables_contract=Contract.evolve,
            columns_contract=Contract.evolve,
            data_type_contract=Contract.discard_row,
        )

    if fails:
        with pytest.raises(RuntimeError, match="pipeline failed"):
            collect()
    else:
        assert collect() is load_info
    assert events == ["collected"]
    summaries = [
        r.message for r in caplog.records if "AWS collection summary" in r.message
    ]
    assert len(summaries) == 1
    assert MEMBER in summaries[0] and "AccessDenied" in summaries[0]
    assert ("interrupted" if fails else "completed") in summaries[0]
