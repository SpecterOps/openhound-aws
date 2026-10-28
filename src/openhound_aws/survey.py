"""Survey an AWS Organization and write the AWS config that collection uses.

This stage is independent of collection: it makes only STS and Organizations
calls, and its only output is a boto3-compatible AWS config file whose
profiles encode the assume-role chain to every active account.
"""

import logging
import os
from dataclasses import dataclass
from pathlib import Path

import boto3
import botocore.session
from boto3.session import Session
from botocore.exceptions import BotoCoreError, ClientError

from .configure import (
    WEB_IDENTITY_PROFILE,
    RuntimeAuthMode,
    RuntimeSource,
    bootstrap_web_identity_config,
    default_config_directory,
    generate_organization_config,
    runtime_source_for_session,
    select_runtime_auth_mode,
)

logger = logging.getLogger(__name__)

DEFAULT_ROLE_SESSION_NAME = "openhound-aws-collection"
DEFAULT_REGION = "us-east-1"


class SurveyError(RuntimeError):
    """The organization could not be surveyed; collection cannot start."""


@dataclass(frozen=True)
class SurveySettings:
    management_account_id: str
    collector_assumed_role_name: str
    management_role_name: str | None = None
    collector_profile_name: str | None = None
    collector_assumed_role_session_name: str = DEFAULT_ROLE_SESSION_NAME
    runtime_auth_mode: RuntimeAuthMode = "auto"
    credentials_file: str | None = None
    endpoint_url: str | None = None
    output_directory: Path | None = None

    @property
    def effective_management_role_name(self) -> str:
        return self.management_role_name or self.collector_assumed_role_name

    @property
    def directory(self) -> Path:
        return self.output_directory or default_config_directory()


def survey_organization(settings: SurveySettings) -> Path:
    """Inventory the organization and write the AWS config for collection."""
    auth_mode = select_runtime_auth_mode(settings.runtime_auth_mode)
    source = _source_session(settings, auth_mode)
    management_account_id = settings.management_account_id
    role_name = settings.effective_management_role_name
    try:
        caller_arn = _client(source, "sts", settings).get_caller_identity()["Arn"]
        runtime_source = runtime_source_for_session(
            source,
            profile_name=settings.collector_profile_name,
            auth_mode=auth_mode,
        )
        if _is_role_session(caller_arn, management_account_id, role_name):
            logger.info(
                "Source identity %s already is %s in management account %s",
                caller_arn,
                role_name,
                management_account_id,
            )
            management = source
            management_role_name: str | None = None
        else:
            management = _assume_role(
                source, settings, management_account_id, role_name
            )
            management_role_name = role_name
        accounts = _list_active_accounts(management, settings)
    except (BotoCoreError, ClientError, KeyError, ValueError) as error:
        raise SurveyError(
            "Cannot survey the AWS organization: failed to authenticate role "
            f"{role_name} in management account {management_account_id} from "
            f"{_describe_source(settings)} ({_error_reason(error)}). Check the "
            "source credentials and that the management role trusts the source "
            "identity."
        ) from None

    source_profiles, source_sso_sessions = _source_profile_config(
        runtime_source.profile_name, settings
    )
    config_path = generate_organization_config(
        settings.directory,
        management_account_id=management_account_id,
        accounts=accounts,
        member_role_name=settings.collector_assumed_role_name,
        management_role_name=management_role_name,
        role_session_name=settings.collector_assumed_role_session_name,
        runtime_source=runtime_source,
        protected_config_paths=_user_aws_files(settings),
        source_profile_configs=source_profiles,
        source_sso_session_configs=source_sso_sessions,
    )
    logger.info(
        "Surveyed AWS organization %s: %s active accounts; wrote %s",
        management_account_id,
        len(accounts),
        config_path,
    )
    return config_path


def _source_session(settings: SurveySettings, auth_mode: str) -> Session:
    """Source identity: the named profile, else the runtime identity."""
    if settings.collector_profile_name is None and auth_mode == "web_identity":
        bootstrap = settings.directory / ".bootstrap-config"
        bootstrap_web_identity_config(
            bootstrap,
            RuntimeSource(
                profile_name=WEB_IDENTITY_PROFILE,
                web_identity_role_arn=os.environ["AWS_ROLE_ARN"],
                web_identity_token_file=str(
                    Path(os.environ["AWS_WEB_IDENTITY_TOKEN_FILE"])
                    .expanduser()
                    .resolve()
                ),
            ),
        )
        return _session(settings, WEB_IDENTITY_PROFILE, config_file=bootstrap)
    return _session(settings, settings.collector_profile_name)


def _session(
    settings: SurveySettings,
    profile_name: str | None,
    *,
    config_file: Path | None = None,
) -> Session:
    sdk_session = botocore.session.Session(profile=profile_name)
    if config_file is not None:
        sdk_session.set_config_variable("config_file", str(config_file))
    if settings.credentials_file:
        sdk_session.set_config_variable(
            "credentials_file", str(Path(settings.credentials_file).expanduser())
        )
    if sdk_session.get_config_variable("region") is None:
        sdk_session.set_config_variable("region", DEFAULT_REGION)
    return boto3.session.Session(botocore_session=sdk_session)


def _client(session: Session, service_name: str, settings: SurveySettings):
    # boto3 stubs type client() per literal service name.
    return session.client(service_name, endpoint_url=settings.endpoint_url)  # type: ignore[call-overload]


def _is_role_session(caller_arn: str, account_id: str, role_name: str) -> bool:
    """Whether the caller is a session of ``role_name`` in ``account_id``."""
    parts = caller_arn.split(":", 5)
    if len(parts) != 6 or parts[2] != "sts" or parts[4] != account_id:
        return False
    resource = parts[5].split("/")
    return (
        len(resource) >= 2
        and resource[0] == "assumed-role"
        and resource[1] == role_name
    )


def _assume_role(
    source: Session,
    settings: SurveySettings,
    account_id: str,
    role_name: str,
) -> Session:
    response = _client(source, "sts", settings).assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/{role_name}",
        RoleSessionName=settings.collector_assumed_role_session_name,
    )
    assumed = response["Credentials"]
    return boto3.session.Session(
        aws_access_key_id=assumed["AccessKeyId"],
        aws_secret_access_key=assumed["SecretAccessKey"],
        aws_session_token=assumed["SessionToken"],
        region_name=source.region_name,
    )


def _list_active_accounts(
    management: Session, settings: SurveySettings
) -> list[dict[str, str]]:
    paginator = _client(management, "organizations", settings).get_paginator(
        "list_accounts"
    )
    accounts = []
    for page in paginator.paginate():
        for account in page.get("Accounts", []):
            status = account.get("Status") or account.get("State")
            if account.get("Id") and status == "ACTIVE":
                accounts.append(account)
    return accounts


def _source_profile_config(
    profile_name: str | None, settings: SurveySettings
) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Copy the source profile and its dependencies, never static keys."""
    if profile_name is None or profile_name == WEB_IDENTITY_PROFILE:
        return {}, {}
    session = botocore.session.Session()
    if settings.credentials_file:
        session.set_config_variable(
            "credentials_file", str(Path(settings.credentials_file).expanduser())
        )
    full_config = session.full_config
    profiles = full_config.get("profiles", {})
    sso_sessions = full_config.get("sso_sessions", {})
    copied_profiles: dict[str, dict[str, str]] = {}
    copied_sso_sessions: dict[str, dict[str, str]] = {}
    pending = [profile_name]
    while pending:
        current_name = pending.pop()
        if current_name in copied_profiles:
            continue
        current = profiles.get(current_name)
        if current is None:
            raise SurveyError(
                f"AWS source profile {current_name!r} does not exist in the configured AWS config"
            )
        copied_profiles[current_name] = current
        parent = current.get("source_profile")
        if parent:
            pending.append(parent)
        sso_session = current.get("sso_session")
        if sso_session:
            session_config = sso_sessions.get(sso_session)
            if session_config is None:
                raise SurveyError(
                    f"AWS source profile {current_name!r} references missing SSO session {sso_session!r}"
                )
            copied_sso_sessions[sso_session] = session_config
    return copied_profiles, copied_sso_sessions


def _user_aws_files(settings: SurveySettings) -> tuple[str | Path, ...]:
    return (
        os.environ.get("AWS_CONFIG_FILE") or Path.home() / ".aws" / "config",
        settings.credentials_file
        or os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
        or Path.home() / ".aws" / "credentials",
    )


def _describe_source(settings: SurveySettings) -> str:
    if settings.collector_profile_name:
        return f"profile {settings.collector_profile_name}"
    return "the runtime identity"


def _error_reason(error: Exception) -> str:
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "AWS API error"))
    return type(error).__name__


class SurveyOnly(Exception):
    """``survey_only`` is set: the config was written and collection must stop."""

    def __init__(self, config_path: Path) -> None:
        super().__init__(
            f"Wrote the surveyed AWS config to {config_path}. Review or edit it, "
            "then set aws_config_file to that path and rerun collection."
        )
        self.config_path = config_path
