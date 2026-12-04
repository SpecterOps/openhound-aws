import ast
import json
import logging
import os
from concurrent.futures import CancelledError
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
    caplog.set_level(logging.INFO)
    auth.log_summary()
    summary = next(
        r.message for r in caplog.records if "AWS collection summary:" in r.message
    )
    assert json.loads(summary.split("AWS collection summary: ", 1)[1]) == {
        "collected": [MANAGEMENT, MEMBER, OTHER],
        "skipped": {},
        "outcome": "complete",
        "complete": [MANAGEMENT, MEMBER, OTHER],
        "partial": [],
    }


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
    assert json.loads(records[0].split("AWS collection summary: ", 1)[1]) == {
        "collected": [MANAGEMENT, OTHER],
        "skipped": {MEMBER: "AccessDenied"},
        "outcome": "partial",
        "complete": [MANAGEMENT, OTHER],
        "partial": [],
    }
    assert f"openhound-account-{MEMBER}" in caplog.text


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
    assert json.loads(summary.split("AWS collection summary: ", 1)[1]) == {
        "collected": [MANAGEMENT, MEMBER, OTHER],
        "skipped": {"unknown": "AccessDenied"},
        "outcome": "partial",
        "complete": [MANAGEMENT, MEMBER, OTHER],
        "partial": [],
    }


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
    load_info = SimpleNamespace(
        load_packages=[
            SimpleNamespace(
                jobs={
                    "completed_jobs": [
                        SimpleNamespace(
                            job_file_info=SimpleNamespace(table_name="accounts")
                        )
                    ]
                }
            )
        ]
    )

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
        with pytest.raises(__import__("click").exceptions.Exit) as stopped:
            collect()
        assert stopped.value.exit_code == 1
        assert "AWS collect failed" in caplog.text
    else:
        assert collect() is load_info
    assert events == ["collected"]
    summaries = [
        r.message for r in caplog.records if "AWS collection summary" in r.message
    ]
    assert len(summaries) == 1
    assert MEMBER in summaries[0] and "AccessDenied" in summaries[0]
    summary = json.loads(summaries[0].split("AWS collection summary: ", 1)[1])
    assert summary == {
        "outcome": "unable to collect" if fails else "partial",
        "collected": [] if fails else [MANAGEMENT, OTHER],
        "complete": [] if fails else [MANAGEMENT, OTHER],
        "partial": [],
        "skipped": {MEMBER: "AccessDenied"},
    }


@pytest.mark.parametrize(
    ("root_config", "method", "directive", "chain"),
    [
        (root_config, method, directive, chain)
        for root_config, method, directive in [
            ("", "shared-credentials-file", "source_profile = uat-start"),
            (
                "credential_source = Environment",
                "env",
                "credential_source = Environment",
            ),
            (
                "credential_source = Ec2InstanceMetadata",
                "iam-role",
                "credential_source = Ec2InstanceMetadata",
            ),
            (
                "credential_source = EcsContainer",
                "container-role",
                "credential_source = EcsContainer",
            ),
            (
                "web_identity_token_file = {token}",
                "assume-role-with-web-identity",
                "source_profile = openhound-runtime-web-identity",
            ),
            ("runtime", "iam-role", "credential_source = Ec2InstanceMetadata"),
            ("runtime", "container-role", "credential_source = EcsContainer"),
        ]
        for chain in (["root"] if root_config == "runtime" else ["nested", "root"])
    ],
)
def test_finished_config_logs_resolved_root_provider(
    tmp_path, monkeypatch, caplog, root_config, method, directive, chain
):
    from datetime import UTC, datetime, timedelta

    from botocore.client import BaseClient
    from botocore.utils import ContainerMetadataFetcher, InstanceMetadataFetcher

    # Exercise real profile-chain resolution. Only AWS I/O is replaced.
    for key in tuple(os.environ):
        if key.startswith("AWS_"):
            monkeypatch.delenv(key)
    token = tmp_path / "token"
    token.write_text("private-token")
    credentials = tmp_path / "credentials"
    credentials.write_text(
        "[uat-start]\naws_access_key_id = private-key\naws_secret_access_key = private-secret\n"
        if method == "shared-credentials-file"
        else ""
    )
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "empty-config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    if method in ("env", "assume-role-with-web-identity"):
        # In the IRSA case this must not override the explicit web-identity profile.
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "private-env-key")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "private-env-secret")
    elif method == "iam-role":
        monkeypatch.setattr(
            InstanceMetadataFetcher,
            "retrieve_iam_role_credentials",
            lambda self: {
                "role_name": "Runtime",
                "access_key": "private-key",
                "secret_key": "private-secret",
                "token": "private-session",
                "expiry_time": expires,
            },
        )
    elif method == "container-role":
        monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/credentials")
        monkeypatch.setattr(
            ContainerMetadataFetcher,
            "retrieve_full_uri",
            lambda *a, **k: {
                "AccessKeyId": "private-key",
                "SecretAccessKey": "private-secret",
                "Token": "private-session",
                "Expiration": expires,
            },
        )
    root_name = (
        "openhound-runtime-web-identity"
        if method == "assume-role-with-web-identity"
        else "uat-start"
    )
    config = tmp_path / "operator-config"
    root = (
        f"role_arn = arn:aws:iam::{OTHER}:role/Runtime\n{root_config.format(token=token)}\n"
        if root_config
        else "region = us-east-1\n"
    )
    if root_config == "runtime":
        root = "region = us-east-1\n"
    config.write_text(
        f"[profile {root_name}]\n{root}\n"
        f"[profile management]\nrole_arn = arn:aws:iam::{MANAGEMENT}:role/Collector\n"
        f"source_profile = {root_name}\n\n"
        f"[profile member]\nrole_arn = arn:aws:iam::{MEMBER}:role/Collector\n"
        "source_profile = management\nbloodhound_collect = true\n"
    )
    if chain == "root":
        config.write_text(f"[profile {root_name}]\n{root}bloodhound_collect = true\n")
    before = config.read_bytes()

    def api_call(client, operation, params):
        if operation in ("AssumeRole", "AssumeRoleWithWebIdentity"):
            return {
                "Credentials": {
                    "AccessKeyId": "private-assumed-key",
                    "SecretAccessKey": "private-assumed-secret",
                    "SessionToken": "private-assumed-session",
                    "Expiration": expires,
                }
            }
        assert operation == "GetCallerIdentity"
        # Force deferred role credentials to resolve, just as a signed API call does.
        client._request_signer._credentials.get_frozen_credentials()
        return {"Account": MEMBER}

    monkeypatch.setattr(BaseClient, "_make_api_call", api_call)
    caplog.set_level(logging.INFO, logger="openhound_aws.auth")
    auth = AWSAuth(config, credentials_file=str(credentials))
    auth.load()
    assert [ctx.account_id for ctx in auth.contexts] == [MEMBER]
    lines = [r.message for r in caplog.records if r.name == "openhound_aws.auth"]
    assert any(
        f"boto3 credentials method = {method};" in line and directive in line
        for line in lines
    )
    assert config.read_bytes() == before
    assert "private-" not in "\n".join(lines)


def test_web_identity_token_path_keeps_the_rotating_kubernetes_symlink(tmp_path):
    """A projected service-account token must stay addressed by its stable path."""
    from openhound_aws.configure import web_identity_token_path

    data = tmp_path / "..2026_11_05_01_13_05.1038325770"
    data.mkdir()
    (data / "token").write_text("jwt")
    link = tmp_path / "token"
    link.symlink_to(data / "token")
    assert web_identity_token_path(str(link)) == str(link)
    assert web_identity_token_path("~/token").startswith("/")
    assert web_identity_token_path(str(tmp_path) + "/./token") == str(link)


def test_denied_authentication_is_in_final_failed_call_summary(
    config_file, opened, caplog
):
    opened.profiles[f"openhound-account-{MEMBER}"] = denied()
    auth = AWSAuth(config_file)
    with caplog.at_level(logging.INFO):
        auth.load()
        auth.log_summary()
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "sts:GetCallerIdentity" in summary
    assert MEMBER in summary and "AccessDenied" in summary


def test_failed_authentication_cli_reports_calls_before_extraction(
    config_file, opened, caplog, monkeypatch, tmp_path
):
    from openhound.main import app as cli_app
    from typer.testing import CliRunner

    for profile in opened.profiles:
        opened.profiles[profile] = denied()
    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(config_file))
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(cli_app, ["collect", "aws", str(tmp_path / "raw")])
    assert result.exit_code == 1
    assert "No AWS profile" in caplog.text
    summary = caplog.text.split("AWS failed collection calls:")[-1]
    assert "sts:GetCallerIdentity" in summary
    assert all(account in summary for account in (MANAGEMENT, MEMBER, OTHER))


@pytest.mark.parametrize("phase", ["construct", "submit", "shutdown"])
def test_executor_failure_preserves_independent_profiles(
    phase, config_file, opened, monkeypatch, caplog
):
    from concurrent.futures import ThreadPoolExecutor

    class Executor:
        def __init__(self, **kwargs):
            if phase == "construct":
                raise RuntimeError("synthetic-secret")
            self.pool = ThreadPoolExecutor(**kwargs)
            self.submitted = 0

        def submit(self, *args):
            self.submitted += 1
            if phase == "submit" and self.submitted == 1:
                raise RuntimeError("synthetic-secret")
            return self.pool.submit(*args)

        def shutdown(self, **kwargs):
            self.pool.shutdown(**kwargs)
            if phase == "shutdown":
                raise RuntimeError("synthetic-secret")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.shutdown(wait=True)

    monkeypatch.setattr(auth_module, "ThreadPoolExecutor", Executor)
    auth = AWSAuth(config_file)
    with caplog.at_level(logging.INFO):
        contexts = auth.contexts
        auth.log_summary()
    assert {c.account_id for c in contexts} == (
        {MEMBER, OTHER} if phase == "submit" else {MANAGEMENT, MEMBER, OTHER}
    )
    assert auth.failures.calls
    assert "synthetic-secret" not in caplog.text


def test_diagnostic_failure_keeps_usable_session(monkeypatch, caplog, tmp_path):
    from openhound_aws.collection_errors import CollectionFailures

    session = object()
    monkeypatch.setattr(auth_module, "sdk_session", lambda *a, **kw: session)

    def fail(*args):
        raise RuntimeError("synthetic-secret")

    monkeypatch.setattr(auth_module, "_log_profile_source", fail)
    failures = CollectionFailures()
    with caplog.at_level(logging.INFO):
        assert (
            auth_module.profile_session(
                tmp_path / "config", "profile", failures=failures
            )
            is session
        )
    assert len(failures.calls) == 1
    assert "synthetic-secret" not in caplog.text


@pytest.mark.parametrize(
    "signal", [RuntimeError, CancelledError, KeyboardInterrupt, SystemExit]
)
def test_identity_failure_survives_sts_cleanup_failure(
    signal, monkeypatch, tmp_path, caplog
):
    primary = signal("synthetic-secret-identity")

    def identity():
        raise primary

    def close():
        raise RuntimeError("synthetic-secret-cleanup")

    monkeypatch.setattr(
        auth_module,
        "profile_session",
        lambda *args, **kwargs: SimpleNamespace(
            client=lambda *a, **kw: SimpleNamespace(
                get_caller_identity=identity, close=close
            )
        ),
    )
    auth = AWSAuth(tmp_path / "unused-config")
    with caplog.at_level(logging.INFO), pytest.raises(signal) as caught:
        auth._open("fixture-profile")
    assert caught.value is primary
    cleanup_calls = {
        (
            "sts:CloseClient",
            "RuntimeError",
            "unknown",
            "global",
            "fixture-profile",
        ): 1
    }
    # A chained cancellation remains control flow, including during cleanup.
    assert auth.failures.calls == (cleanup_calls if signal is RuntimeError else {})
    assert "synthetic-secret" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
