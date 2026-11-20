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

from openhound_aws.configure import (
    WEB_IDENTITY_PROFILE,
    MemberRoleSource,
    RuntimeAuthMode,
    RuntimeSource,
    SelectedAuthMode,
    bootstrap_web_identity_config,
    default_config_directory,
    error_reason,
    generate_organization_config,
    runtime_source_for_session,
    sdk_session,
    select_runtime_auth_mode,
    web_identity_token_path,
)
from openhound_aws.errors import OperationalError, failure_message

logger = logging.getLogger(__name__)

DEFAULT_ROLE_SESSION_NAME = "openhound-aws-collection"


class SurveyError(OperationalError):
    """The organization could not be surveyed; collection cannot start."""


class SurveyOnly(Exception):
    """``survey_only`` is set: the config was written and collection must stop."""

    def __init__(self, config_path: Path) -> None:
        super().__init__(
            f"Wrote the surveyed AWS config to {config_path}. Review or edit it, "
            "then set aws_config_file to that path and rerun collection."
        )
        self.config_path = config_path


@dataclass(frozen=True)
class SurveySettings:
    """What to survey and how to reach it.

    The source identity is ``collector_profile_name``, or the runtime identity
    when it is unset. It assumes ``management_role_name`` (default
    ``collector_assumed_role_name``) in ``management_account_id``; members are
    reached through ``collector_assumed_role_name``.
    """

    management_account_id: str
    collector_assumed_role_name: str
    member_role_source: MemberRoleSource
    management_role_name: str | None = None
    collector_profile_name: str | None = None
    collector_assumed_role_session_name: str = DEFAULT_ROLE_SESSION_NAME
    runtime_auth_mode: RuntimeAuthMode = "auto"
    source_config_file: str | None = None
    credentials_file: str | None = None
    endpoint_url: str | None = None
    output_directory: Path | None = None

    @property
    def effective_management_role_name(self) -> str:
        return self.management_role_name or self.collector_assumed_role_name

    @property
    def directory(self) -> Path:
        return self.output_directory or default_config_directory()


def _source_session(settings: SurveySettings, auth_mode: SelectedAuthMode) -> Session:
    """Source identity: the named profile, else the runtime identity."""
    if settings.collector_profile_name is None and auth_mode == "web_identity":
        bootstrap = settings.directory.expanduser() / ".bootstrap-config"
        if bootstrap.is_symlink() or bootstrap.resolve() in {
            Path(path).expanduser().resolve() for path in _user_aws_files(settings)
        }:
            raise SurveyError("Bootstrap config must be separate from user AWS files")
        bootstrap_web_identity_config(
            bootstrap,
            RuntimeSource(
                profile_name=WEB_IDENTITY_PROFILE,
                web_identity_role_arn=os.environ["AWS_ROLE_ARN"],
                web_identity_token_file=web_identity_token_path(
                    os.environ["AWS_WEB_IDENTITY_TOKEN_FILE"]
                ),
            ),
        )
        return sdk_session(
            WEB_IDENTITY_PROFILE,
            config_file=bootstrap,
            credentials_file=settings.credentials_file,
        )
    return sdk_session(
        settings.collector_profile_name,
        config_file=Path(settings.source_config_file).expanduser()
        if settings.source_config_file
        else None,
        credentials_file=settings.credentials_file,
    )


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

    botocore_session = botocore.session.Session()
    if settings.credentials_file:
        botocore_session.set_config_variable(
            "credentials_file", str(Path(settings.credentials_file).expanduser())
        )
    if settings.source_config_file:
        botocore_session.set_config_variable(
            "config_file", str(Path(settings.source_config_file).expanduser())
        )
    full_config = botocore_session.full_config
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
        *((settings.source_config_file,) if settings.source_config_file else ()),
        os.environ.get("AWS_CONFIG_FILE") or Path.home() / ".aws" / "config",
        settings.credentials_file
        or os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
        or Path.home() / ".aws" / "credentials",
    )


def _describe_source(settings: SurveySettings) -> str:
    if settings.collector_profile_name:
        return f"profile {settings.collector_profile_name}"
    return "the runtime identity"


def survey_organization(settings: SurveySettings) -> Path:
    """Inventory the organization and write the AWS config for collection."""
    try:
        auth_mode = (
            "default_chain"
            if settings.collector_profile_name
            else select_runtime_auth_mode(settings.runtime_auth_mode)
        )
        source = _source_session(settings, auth_mode)
    except (BotoCoreError, ClientError, OSError, ValueError) as error:
        raise SurveyError(
            "Cannot initialize the survey source identity. Check collector_profile_name, source_config_file, credentials_file, runtime_auth_mode and AWS_ROLE_ARN/AWS_WEB_IDENTITY_TOKEN_FILE. "
            + failure_message(error)
        ) from error
    management_account_id = settings.management_account_id
    role_name = settings.effective_management_role_name
    operation = "STS GetCallerIdentity / source credential resolution"
    try:
        caller = _client(source, "sts", settings).get_caller_identity()
        caller_arn = caller["Arn"]
        runtime_source = runtime_source_for_session(
            source,
            profile_name=settings.collector_profile_name,
            auth_mode=auth_mode,
        )
        root_directive = (
            f"source_profile = {runtime_source.profile_name}"
            if runtime_source.profile_name
            else f"credential_source = {runtime_source.credential_source}"
        )
        credentials = source.get_credentials()
        if credentials is None:
            raise ValueError("boto3 could not resolve source credentials")
        logger.info(
            "Survey source identity %s: boto3 credentials method = %s; "
            "root directive: %s; member_role_source = %s",
            caller_arn,
            credentials.method,
            root_directive,
            settings.member_role_source,
        )
        management_role_name: str | None
        if caller["Account"] == management_account_id and (
            settings.management_role_name is None
            or _is_role_session(caller_arn, management_account_id, role_name)
        ):
            logger.info(
                "Source identity %s is the management identity in account %s; no role assumed",
                caller_arn,
                management_account_id,
            )
            management = source
            management_role_name = None
        else:
            operation = "STS AssumeRole"
            management = _assume_role(
                source, settings, management_account_id, role_name
            )
            management_role_name = role_name
        operation = "Organizations ListAccounts"
        accounts = _list_active_accounts(management, settings)
    except (BotoCoreError, ClientError, KeyError, ValueError) as error:
        raise SurveyError(
            f"Cannot survey the AWS organization: {operation} failed for role "
            f"{role_name} in management account {management_account_id} from "
            f"{_describe_source(settings)} ({error_reason(error)}). Check the "
            "source credentials and that the management role trusts the source "
            "identity."
        ) from error

    source_profiles, source_sso_sessions = _source_profile_config(
        runtime_source.profile_name, settings
    )
    try:
        config_path = generate_organization_config(
            settings.directory,
            management_account_id=management_account_id,
            accounts=accounts,
            member_role_name=settings.collector_assumed_role_name,
            member_role_source=settings.member_role_source,
            management_role_name=management_role_name,
            role_session_name=settings.collector_assumed_role_session_name,
            runtime_source=runtime_source,
            protected_config_paths=_user_aws_files(settings),
            source_profile_configs=source_profiles,
            source_sso_session_configs=source_sso_sessions,
        )
    except ValueError as error:
        raise SurveyError(
            f"Cannot write the surveyed AWS config: {failure_message(error)}"
        ) from error
    except OSError as error:
        raise SurveyError(
            "Cannot write the surveyed AWS config. Check the output directory, permissions and disk space. "
            + failure_message(error)
        ) from error

    logger.info(
        "Surveyed AWS organization %s: %s active accounts; wrote %s",
        management_account_id,
        len(accounts),
        config_path,
    )
    return config_path
