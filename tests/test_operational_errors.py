"""Offline regressions for AWS-owned command and deferred failure seams."""

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from openhound.main import app
from typer.testing import CliRunner

import openhound_aws.main as aws_main
import openhound_aws.source as source_module
from openhound_aws.auth import AWSCredentials, ConfigurationError


def test_unexpected_source_failure_is_safe_and_nonzero(monkeypatch, tmp_path, caplog):
    def fail(**kwargs):
        raise RuntimeError("secret-value-in-provider-output")

    monkeypatch.setattr(source_module, "source", fail)
    with caplog.at_level(logging.DEBUG):
        result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path)])
    assert result.exit_code == 1
    assert "AWS collect failed" in caplog.text
    assert "RuntimeError" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text + result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "field",
    [
        "aws_config_file",
        "management_account_id",
        "collector_assumed_role_name",
        "credentials_file",
    ],
)
def test_blank_credentials_fail_before_aws(field):
    credentials = AWSCredentials(**{field: "   "})
    with pytest.raises(ConfigurationError, match=field):
        credentials.validate()


def test_resource_iteration_failure_preserves_records_and_is_redacted(caplog):
    from openhound_aws.asset import AWSOpenHound

    collector = AWSOpenHound("offline")

    @collector.resource(name="broken")
    def broken():
        yield {"id": 1}
        raise RuntimeError("secret-value-in-provider-output")

    assert list(broken) == [{"id": 1}]
    assert "secret-value-in-provider-output" not in caplog.text


@pytest.mark.parametrize("operation", ["preprocess", "convert"])
def test_processing_callback_failure_is_safe(operation, monkeypatch, tmp_path, caplog):
    import duckdb

    def fail(*args, **kwargs):
        raise RuntimeError("secret-value-in-provider-output")

    monkeypatch.setattr(aws_main, "materialize_empty_resource_schemas", fail)
    monkeypatch.setattr(source_module, "source", fail)
    lookup = tmp_path / "lookup.duckdb"
    with duckdb.connect(str(lookup)):
        pass
    args = [operation, "aws", str(tmp_path)]
    args += (
        [str(lookup)]
        if operation == "preprocess"
        else [str(tmp_path / "graph"), "--lookup-file", str(lookup)]
    )
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1
    assert f"AWS {operation} failed" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text + result.output


def test_scheduler_missing_configuration_is_actionable(monkeypatch, caplog):
    import runpy

    import click
    import dlt

    def missing(self, key):
        raise KeyError("secret-value-in-provider-output")

    monkeypatch.setattr(type(dlt.config), "__getitem__", missing)
    with pytest.raises(click.exceptions.Exit) as error:
        runpy.run_path(
            str(Path(__file__).parents[1] / "src/scheduler.py"),
            run_name="scheduler_test",
        )["start"]()
    assert error.value.exit_code == 1
    assert "destination.bloodhoundenterprise.url" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text


def test_collection_summary_failure_does_not_mask_primary(
    monkeypatch, tmp_path, caplog
):
    from openhound.core.collect import Collector

    class Auth:
        def log_summary(self, **kwargs):
            raise RuntimeError("summary-secret")

    def source(**kwargs):
        kwargs["on_authenticated"](Auth())
        # OpenHound 0.6 reads the section and name of the source it receives.
        return SimpleNamespace(section="aws", name="aws")

    def fail(*args, **kwargs):
        raise OSError("primary-secret")

    monkeypatch.setattr(source_module, "source", source)
    monkeypatch.setattr(Collector, "run", fail)
    result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path)])
    assert result.exit_code == 1
    assert "OSError" in caplog.text
    assert "primary-secret" not in caplog.text
    assert "summary-secret" not in caplog.text


@pytest.mark.parametrize(
    "method",
    [
        "_find_all_objects",
        "_find_single_row",
        "iter_s3_conversion_partitions_for_account",
        "iter_resource_permission_contexts_for_account",
    ],
)
def test_corrupt_lookup_queries_are_fatal_without_raw_sql(method):
    import duckdb

    from openhound_aws.errors import OperationalError
    from openhound_aws.lookup import AWSLookup

    with duckdb.connect() as con:
        lookup = AWSLookup(con)
        with pytest.raises(OperationalError):
            if method.startswith("_find"):
                getattr(lookup, method)("select * from secret_missing_table")
            elif method == "iter_s3_conversion_partitions_for_account":
                list(getattr(lookup, method)("123456789012"))
            else:
                list(getattr(lookup, method)("123456789012", resource_types=["s3"]))


def test_conversion_closes_lookup_after_callback_failure(monkeypatch, tmp_path):
    import duckdb

    clients = []
    original = aws_main.AWSLookup.__init__

    def track(self, client, *args, **kwargs):
        clients.append(client)
        original(self, client, *args, **kwargs)

    def fail(*args, **kwargs):
        raise RuntimeError("offline")

    monkeypatch.setattr(aws_main.AWSLookup, "__init__", track)
    monkeypatch.setattr(source_module, "source", fail)
    lookup = tmp_path / "lookup.duckdb"
    with duckdb.connect(str(lookup)):
        pass
    result = CliRunner().invoke(
        app,
        [
            "convert",
            "aws",
            str(tmp_path),
            str(tmp_path / "graph"),
            "--lookup-file",
            str(lookup),
        ],
    )
    assert result.exit_code == 1
    assert len(clients) == 1
    with pytest.raises(duckdb.ConnectionException, match="closed"):
        clients[0].execute("select 1")


def test_survey_provider_setup_failure_has_context(monkeypatch, tmp_path):
    from openhound_aws import survey
    from openhound_aws.errors import OperationalError

    def fail(*args, **kwargs):
        raise OSError("secret-value-in-provider-output")

    monkeypatch.setattr(survey, "_source_session", fail)
    settings = survey.SurveySettings(
        management_account_id="123456789012",
        collector_assumed_role_name="Collector",
        member_role_source="source",
        output_directory=tmp_path,
    )
    with pytest.raises(OperationalError, match="source identity") as caught:
        survey.survey_organization(settings)
    assert caught.value.__cause__ is not None
    assert "secret-value-in-provider-output" not in str(caught.value)


@pytest.mark.parametrize(
    "name", ["max_pool_connections", "connect_timeout", "read_timeout", "max_attempts"]
)
def test_source_rejects_invalid_limits_before_survey(name, monkeypatch):
    def no_remote(*args, **kwargs):
        pytest.fail("configuration must be validated before survey")

    monkeypatch.setattr(source_module, "survey_organization", no_remote)
    with pytest.raises(ConfigurationError, match=name):
        source_module.source(
            credentials=AWSCredentials(
                management_account_id="123456789012",
                collector_assumed_role_name="Collector",
                member_role_source="source",
            ),
            survey=True,
            **{name: -1},
        )


@pytest.mark.parametrize(
    "signal",
    [
        KeyboardInterrupt,
        SystemExit,
        __import__("concurrent.futures").futures.CancelledError,
    ],
)
def test_command_control_signals_propagate(signal, monkeypatch, tmp_path):
    from openhound.core.app import Contract
    from openhound.core.progress import Progress

    def fail(**kwargs):
        raise signal()

    monkeypatch.setattr(source_module, "source", fail)
    with pytest.raises(signal):
        aws_main.app.collector(
            output_path=tmp_path,
            resources=None,
            progress=Progress.log,
            tables_contract=Contract.evolve,
            columns_contract=Contract.evolve,
            data_type_contract=Contract.discard_row,
        )


@pytest.mark.parametrize("phase", ["client", "pagination", "later_page"])
@pytest.mark.parametrize(
    "module,name,regional",
    [
        ("account", "regions", False),
        ("ec2", "ec2_instances", True),
        ("iam", "gaad", False),
        ("eks", "eks", False),
        ("s3", "s3_buckets", False),
        ("kms", "kms_keys", True),
        ("ssm", "ssm_managed_instances", True),
        ("lambda_function", "lambda_functions", True),
        ("cloudformation", "cloudformation_stacks", True),
        ("resource_explorer", "resources", False),
    ],
)
def test_service_inventory_failure_is_isolated(module, name, regional, phase, caplog):
    caplog.set_level(logging.INFO)
    import importlib
    from types import SimpleNamespace

    import dlt
    from botocore.exceptions import EndpointConnectionError

    from openhound_aws.models import Account, AWSRegion

    def fail():
        raise EndpointConnectionError(
            endpoint_url="https://secret-value-in-provider-output"
        )

    class Client:
        def __getattr__(self, operation):
            def call(*args, **kwargs):
                if operation == "list_views":
                    return {"Views": ["view"]}
                if operation == "get_paginator":
                    return self
                if operation == "paginate":
                    return pages()
                fail()

            return call

    def pages():
        if phase == "later_page":
            yield {}
        fail()

    def client(*args, **kwargs):
        if phase == "client":
            fail()
        return Client()

    account_id = "123456789012"
    ctx = SimpleNamespace(
        account_id=account_id,
        endpoint_url=None,
        session=SimpleNamespace(client=client, region_name="us-east-1"),
    )
    auth = {account_id: ctx}
    row = (
        AWSRegion(AccountId=account_id, RegionName="us-east-1")
        if regional
        else Account(AccountId=account_id)
    )
    resource = getattr(
        importlib.import_module("openhound_aws.resources." + module), name
    )
    args = [auth]
    if name == "s3_buckets":
        from openhound_aws.auth import BucketPolicyConfiguration

        args.append(BucketPolicyConfiguration(include=True))
    rows = list(dlt.resource([row], name="offline_input") | resource(*args))
    assert len(rows) == (1 if name == "gaad" and phase == "later_page" else 0)
    assert "EndpointConnectionError" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text


@pytest.mark.parametrize("entrypoint", ["installed", "module", "source"])
@pytest.mark.parametrize("failure", ["missing", "blank", "wrong_type", "deferred"])
def test_real_cli_reports_aws_failures(entrypoint, failure, tmp_path):
    import os
    import subprocess
    import sys

    repo = Path(__file__).parents[1]
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("SOURCES__", "DESTINATION__", "RUNTIME__", "AWS_"))
    }
    env.update(
        HOME=str(tmp_path),
        DLT_DATA_DIR=str(tmp_path / "dlt"),
        RUNTIME__LOG_PATH=str(tmp_path / "logs"),
        RUNTIME__LOG_LEVEL="DEBUG",
        RUNTIME__DLTHUB_TELEMETRY="false",
        AWS_EC2_METADATA_DISABLED="true",
    )
    args = ["collect", "aws", str(tmp_path / "raw"), "--progress", "log"]
    if failure == "blank":
        env["SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE"] = "   "
    elif failure == "wrong_type":
        env["SOURCES__AWS__MAX_POOL_CONNECTIONS"] = "secret-value-in-provider-output"
    if failure == "deferred":
        # Exercise installed plugin dispatch and a real DLT extraction failure.
        # Entry launch still uses the requested executable/module source entry.
        site = tmp_path / "sitecustomize.py"
        site.write_text("""
import dlt
import openhound_aws.source as source
@dlt.resource(name='broken')
def broken():
    yield {'id': 1}
    raise RuntimeError('secret-value-in-provider-output')
@dlt.source(name='offline')
def offline():
    return broken
source.source = lambda **kwargs: offline()
""")
        env["PYTHONPATH"] = str(tmp_path)
    command = {
        "installed": [str(Path(sys.executable).parent / "openhound")],
        "module": [sys.executable, "-m", "openhound"],
        "source": [sys.executable, str(repo / "src/main.py")],
    }[entrypoint]
    result = subprocess.run(
        command + args,
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    output = result.stdout + result.stderr
    logs = "\n".join(p.read_text() for p in (tmp_path / "logs").rglob("*.log"))
    assert result.returncode == 1, output
    assert "Traceback" not in output
    assert "secret-value-in-provider-output" not in output + logs
    if failure in ("missing", "blank"):
        assert "aws_config_file" in output + logs
    elif failure == "wrong_type":
        assert "max_pool_connections" in output + logs
    else:
        assert "AWS collect failed" in output + logs
        assert "RuntimeError" in output + logs


@pytest.mark.parametrize("field", ["url", "token_id", "token_key"])
def test_enterprise_destination_requires_nonblank_selected_settings(field, monkeypatch):
    from openhound_aws.errors import OperationalError
    from openhound_aws.runtime import enterprise_settings

    for key, value in {
        "url": "https://example.invalid",
        "token_id": "offline",
        "token_key": "offline",
    }.items():
        monkeypatch.setenv(
            f"DESTINATION__BLOODHOUNDENTERPRISE__{key.upper()}",
            "   " if key == field else value,
        )
    with pytest.raises(OperationalError, match=field):
        enterprise_settings()


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid:bad",
        "https://[broken",
        "ftp://example.invalid",
        "https://user:secret@example.invalid",
        "https://example.invalid/?token=secret",
    ],
)
def test_enterprise_destination_rejects_malformed_url(url):
    from openhound_aws.errors import OperationalError
    from openhound_aws.runtime import enterprise_settings

    with pytest.raises(
        OperationalError, match="destination.bloodhoundenterprise.url"
    ) as caught:
        enterprise_settings(url=url, token_id="offline", token_key="offline")
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("phase", ["construct", "start"])
def test_scheduler_service_failures_are_nonzero_and_safe(phase, monkeypatch, caplog):
    import runpy

    import click
    from openhound.scheduler import service

    from openhound_aws import runtime

    monkeypatch.setattr(
        runtime,
        "enterprise_settings",
        lambda: {
            "url": "https://example.invalid",
            "token_id": "offline",
            "token_key": "offline",
        },
    )
    monkeypatch.setenv("DESTINATION__BLOODHOUNDENTERPRISE__COLLECTOR_NAME", "aws")

    class Service:
        def __init__(self, **kwargs):
            if phase == "construct":
                raise OSError("secret-value-in-provider-output")

        def start(self):
            raise RuntimeError("secret-value-in-provider-output")

    monkeypatch.setattr(service, "Service", Service)
    with pytest.raises(click.exceptions.Exit) as caught:
        runpy.run_path(str(Path(__file__).parents[1] / "src/scheduler.py"))["start"]()
    assert caught.value.exit_code == 1
    assert "AWS scheduler failed" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text


@pytest.mark.parametrize("operation", ["preprocess", "convert"])
def test_malformed_collected_data_is_fatal_and_safe(
    operation, tmp_path, monkeypatch, caplog
):
    import gzip

    import duckdb

    source_path = tmp_path / "raw"
    (source_path / "accounts").mkdir(parents=True)
    with gzip.open(source_path / "accounts" / "bad.jsonl.gz", "wt") as stream:
        stream.write("{secret-value-in-provider-output")
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setenv(
        "SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(tmp_path / "config")
    )
    lookup = tmp_path / "lookup.duckdb"
    if operation == "convert":
        with duckdb.connect(str(lookup)):
            pass
    args = [operation, "aws", str(source_path)]
    args += (
        [str(lookup)]
        if operation == "preprocess"
        else [str(tmp_path / "graph"), "--lookup-file", str(lookup)]
    )
    with caplog.at_level(logging.DEBUG):
        result = CliRunner().invoke(app, args)
    assert result.exit_code == 1
    assert f"AWS {operation} failed" in caplog.text
    assert "secret-value-in-provider-output" not in caplog.text + result.output


@pytest.mark.parametrize("failure", ["typed_logging", "malformed_toml"])
def test_characterize_accepted_upstream_startup_limit(failure, tmp_path):
    import os
    import subprocess
    import sys

    env = dict(
        os.environ,
        HOME=str(tmp_path),
        DLT_DATA_DIR=str(tmp_path / "dlt"),
        RUNTIME__DLTHUB_TELEMETRY="false",
    )
    if failure == "typed_logging":
        env["RUNTIME__LOG_MAX_BYTES"] = "invalid-integer"
    else:
        (tmp_path / ".dlt").mkdir()
        (tmp_path / ".dlt" / "config.toml").write_text("[invalid")
    result = subprocess.run(
        [sys.executable, "-m", "openhound", "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    # These execute before AWS plugin loading and remain framework-owned.
    assert result.returncode != 0
    assert "Traceback" in result.stderr


def test_conversion_cleanup_preserves_primary_failure(monkeypatch, tmp_path, caplog):
    import duckdb

    class BrokenConnection:
        def close(self):
            raise RuntimeError("secondary-secret")

    monkeypatch.setattr(duckdb, "connect", lambda *args, **kwargs: BrokenConnection())
    monkeypatch.setattr(
        aws_main.AWSLookup,
        "__init__",
        lambda self, client: setattr(self, "client", client),
    )

    def fail(*args, **kwargs):
        raise PermissionError("primary-secret")

    monkeypatch.setattr(aws_main, "configure_preprocessing_memory", fail)
    import click

    with pytest.raises(click.exceptions.Exit) as caught:
        aws_main.app.converter(input_path=tmp_path, output_path=tmp_path / "graph")
    assert caught.value.exit_code == 1
    assert isinstance(caught.value.__context__, PermissionError)
    assert "PermissionError" in caplog.text
    assert "primary-secret" not in caplog.text
    assert "secondary-secret" not in caplog.text


@pytest.mark.parametrize(
    "provider_error",
    [
        "NoCredentialsError",
        "PartialCredentialsError",
        "ProfileNotFound",
        "ConfigParseError",
        "CredentialRetrievalError",
        "UnauthorizedSSOTokenError",
        "InvalidConfigError",
        "RuntimeError",
    ],
)
def test_profile_worker_failures_reach_cli_safely(
    provider_error, tmp_path, monkeypatch, caplog
):
    from botocore import exceptions

    from openhound_aws.auth import AWSAuth

    factories = {
        "NoCredentialsError": lambda: exceptions.NoCredentialsError(),
        "PartialCredentialsError": lambda: exceptions.PartialCredentialsError(
            provider="env", cred_var="secret-provider-value"
        ),
        "ProfileNotFound": lambda: exceptions.ProfileNotFound(
            profile="secret-provider-value"
        ),
        "ConfigParseError": lambda: exceptions.ConfigParseError(
            path="secret-provider-value"
        ),
        "CredentialRetrievalError": lambda: exceptions.CredentialRetrievalError(
            provider="process", error_msg="secret-provider-value"
        ),
        "UnauthorizedSSOTokenError": lambda: exceptions.UnauthorizedSSOTokenError(),
        "InvalidConfigError": lambda: exceptions.InvalidConfigError(
            error_msg="secret-provider-value"
        ),
        "RuntimeError": lambda: RuntimeError("secret-provider-value"),
    }
    config = tmp_path / "aws-config"
    config.write_text("[profile offline]\nbloodhound_collect = true\n")
    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(config))

    def fail(self, profile):
        raise factories[provider_error]()

    monkeypatch.setattr(AWSAuth, "_open", fail)
    with caplog.at_level(logging.DEBUG):
        result = CliRunner().invoke(app, ["collect", "aws", str(tmp_path / "out")])
    assert result.exit_code == 1
    assert "AWS collect failed" in caplog.text
    assert provider_error in caplog.text
    assert "secret-provider-value" not in caplog.text + result.output
    assert "Traceback" not in result.output


def test_preprocessing_database_error_keeps_safe_message_and_cause(monkeypatch):
    import importlib

    import duckdb

    transforms = importlib.import_module("openhound_aws.transforms")
    error = duckdb.BinderException("secret-query-or-data")

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(transforms, "create_permission_catalogs", fail)
    with (
        duckdb.connect() as con,
        pytest.raises(RuntimeError, match="AWS preprocessing failed") as caught,
    ):
        transforms.transforms(con)
    assert caught.value.__cause__ is error
    assert "secret-query-or-data" not in str(caught.value)


@pytest.mark.parametrize(
    "args,expected",
    [
        (["--help"], 0),
        (["collect", "aws", "--help"], 0),
        (["collect", "aws", "--does-not-exist"], 2),
    ],
)
def test_aws_registration_preserves_help_and_usage(args, expected):
    result = CliRunner().invoke(app, args)
    assert result.exit_code == expected
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "field,value",
    [
        ("management_account_id", "123"),
        ("management_account_id", "abcdefghijkl"),
        ("collector_assumed_role_name", "bad role"),
        ("management_role_name", "bad\nrole"),
        ("collector_assumed_role_session_name", "x"),
        ("collector_assumed_role_session_name", "x" * 65),
        ("runtime_auth_mode", "unsupported"),
    ],
)
def test_invalid_credential_settings_name_setting_without_value(field, value):
    credentials = AWSCredentials(**{field: value})
    with pytest.raises(ConfigurationError, match=field) as caught:
        credentials.validate()
    assert value not in str(caught.value)


def test_source_rejects_negative_object_limit_before_survey(monkeypatch):
    from openhound_aws.auth import BucketPolicyConfiguration

    def no_remote(*args, **kwargs):
        pytest.fail("configuration must be validated before survey")

    monkeypatch.setattr(source_module, "survey_organization", no_remote)
    with pytest.raises(ConfigurationError, match="max_objects"):
        source_module.source(
            credentials=AWSCredentials(
                management_account_id="123456789012",
                collector_assumed_role_name="Collector",
                member_role_source="source",
            ),
            bucket_policy=BucketPolicyConfiguration(max_objects=-1),
            survey=True,
        )


@pytest.mark.parametrize(
    "failure,clue",
    [
        ("connection", "network"),
        ("timeout", "network"),
        ("unauthorized", "credentials"),
        ("forbidden", "permissions"),
        ("throttled", "retry"),
        ("server", "retry"),
    ],
)
def test_destination_failure_has_safe_remediation(
    failure, clue, monkeypatch, tmp_path, caplog
):
    import duckdb
    import requests
    from openhound.core.clients.bloodhound import BloodHoundHTTPError
    from openhound.core.convert import Converter

    errors = {
        "connection": requests.ConnectionError("secret-response-body"),
        "timeout": requests.Timeout("secret-response-body"),
        "unauthorized": BloodHoundHTTPError("secret-response-body", 401),
        "forbidden": BloodHoundHTTPError("secret-response-body", 403),
        "throttled": BloodHoundHTTPError("secret-response-body", 429),
        "server": BloodHoundHTTPError("secret-response-body", 503),
    }

    def fail(*args, **kwargs):
        raise errors[failure]

    monkeypatch.setattr(Converter, "run", fail)
    monkeypatch.setattr(source_module, "source", lambda **kwargs: object())
    lookup = tmp_path / "lookup.duckdb"
    with duckdb.connect(str(lookup)):
        pass
    with caplog.at_level(logging.DEBUG):
        result = CliRunner().invoke(
            app,
            [
                "convert",
                "aws",
                str(tmp_path),
                str(tmp_path / "graph"),
                "--lookup-file",
                str(lookup),
            ],
        )
    assert result.exit_code == 1
    assert clue in caplog.text.lower()
    assert "secret-response-body" not in caplog.text + result.output
