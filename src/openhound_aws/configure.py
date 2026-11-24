"""Generate collector-owned AWS shared-config profiles for an organization."""

from __future__ import annotations

import configparser
import logging
import os
import shutil
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import boto3
import botocore.session
from boto3.session import Session
from botocore.config import Config
from botocore.exceptions import ClientError

from openhound_aws.errors import ConfigurationValueError

MemberRoleSource = Literal["source", "management"]

RuntimeAuthMode = Literal["auto", "web_identity", "default_chain"]
SelectedAuthMode = Literal["web_identity", "default_chain"]

DEFAULT_REGION = "us-east-1"

WEB_IDENTITY_PROFILE = "openhound-runtime-web-identity"
MANAGEMENT_PROFILE = "openhound-management"
COLLECT_KEY = "bloodhound_collect"
ORGANIZATION_MANAGEMENT_KEY = "bloodhound_organization_management"
STATIC_CREDENTIAL_KEYS = {
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
}


@dataclass(frozen=True)
class RuntimeSource:
    """AWS shared-config source directive for the active runtime identity."""

    profile_name: str | None = None
    credential_source: str | None = None
    web_identity_role_arn: str | None = None
    web_identity_token_file: str | None = None


def web_identity_token_path(value: str) -> str:
    """Absolute token path, without resolving symlinks.

    Kubernetes serves a projected service-account token through a symlink chain whose
    target directory is replaced on every refresh (``..2026_11_05_01_13_05.1038325770``).
    Resolving the link bakes that rotating directory into the generated configuration, so
    the collector loses the token as soon as the kubelet refreshes it. Expand ``~`` and
    normalise a relative path, then keep the path exactly as the runtime presented it.
    """
    return os.path.abspath(os.path.expanduser(value))


def has_web_identity_environment(environ: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if environ is None else environ
    role_arn = environ.get("AWS_ROLE_ARN")
    token_file = environ.get("AWS_WEB_IDENTITY_TOKEN_FILE")
    return bool(role_arn and token_file and Path(token_file).is_file())


def select_runtime_auth_mode(
    configured: RuntimeAuthMode,
    environ: Mapping[str, str] | None = None,
) -> SelectedAuthMode:
    if configured == "web_identity":
        if not has_web_identity_environment(environ):
            raise ConfigurationValueError(
                "runtime_auth_mode=web_identity requires AWS_ROLE_ARN, "
                "AWS_WEB_IDENTITY_TOKEN_FILE, and an existing token file"
            )
        return "web_identity"
    if configured == "auto" and has_web_identity_environment(environ):
        return "web_identity"
    if configured in ("auto", "default_chain"):
        return "default_chain"
    raise ConfigurationValueError(
        "Unsupported runtime_auth_mode; use auto, web_identity, or default_chain"
    )


def runtime_source_for_session(
    session,
    *,
    profile_name: str | None,
    auth_mode: SelectedAuthMode,
    environ: Mapping[str, str] | None = None,
) -> RuntimeSource:
    """Map boto3's resolved provider to an AWS-supported profile source."""
    environ = os.environ if environ is None else environ
    credentials = session.get_credentials()
    if profile_name:
        return RuntimeSource(profile_name=profile_name)
    if auth_mode == "web_identity" or (
        credentials is not None
        and credentials.method == "assume-role-with-web-identity"
    ):
        return RuntimeSource(
            profile_name=WEB_IDENTITY_PROFILE,
            web_identity_role_arn=environ["AWS_ROLE_ARN"],
            web_identity_token_file=web_identity_token_path(
                environ["AWS_WEB_IDENTITY_TOKEN_FILE"]
            ),
        )
    if credentials is None:
        raise ConfigurationValueError(
            "boto3 could not resolve credentials from the runtime provider chain"
        )

    credential_sources = {
        "env": "Environment",
        "iam-role": "Ec2InstanceMetadata",
        "container-role": "EcsContainer",
    }
    credential_source = credential_sources.get(credentials.method)
    if credential_source:
        return RuntimeSource(credential_source=credential_source)

    # A selected named profile is the correct source for SSO, shared-file,
    # credential_process, and existing AssumeRole profile providers. When the
    # default profile supplied credentials, `default` is the valid profile
    # reference for the generated role chain.
    return RuntimeSource(
        profile_name=profile_name or getattr(session, "profile_name", None) or "default"
    )


def default_config_directory() -> Path:
    config_root = os.environ.get("XDG_CONFIG_HOME")
    if config_root:
        return Path(config_root).expanduser() / "openhound" / "aws"
    return Path.home() / ".config" / "openhound" / "aws"


def bootstrap_web_identity_config(path: Path, runtime_source: RuntimeSource) -> None:
    """Write a temporary profile so explicit IRSA ignores higher-priority env creds."""
    if (
        not runtime_source.web_identity_role_arn
        or not runtime_source.web_identity_token_file
    ):
        raise ConfigurationValueError(
            "web identity profile requires a role ARN and token file"
        )
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    config = configparser.RawConfigParser()
    config[f"profile {WEB_IDENTITY_PROFILE}"] = {
        "role_arn": runtime_source.web_identity_role_arn,
        "web_identity_token_file": runtime_source.web_identity_token_file,
        "role_session_name": "openhound-runtime",
    }
    with path.open("w") as handle:
        config.write(handle)
    path.chmod(0o600)


def sdk_session(
    profile_name: str | None,
    *,
    config_file: str | Path | None = None,
    credentials_file: str | Path | None = None,
    client_config: Config | None = None,
) -> Session:
    """A boto3 session for ``profile_name`` that reads the given AWS files.

    The region is ``AWS_DEFAULT_REGION``, else the profile's own (botocore
    resolves both), else ``AWS_REGION``, else ``us-east-1``: nothing the
    collector does is pinned to one region, but STS and region discovery need
    an endpoint.
    """
    botocore_session = botocore.session.Session(profile=profile_name)
    if config_file is not None:
        botocore_session.set_config_variable("config_file", str(config_file))
    if credentials_file is not None:
        botocore_session.set_config_variable(
            "credentials_file", str(Path(credentials_file).expanduser())
        )
    if botocore_session.get_config_variable("region") is None:
        botocore_session.set_config_variable(
            "region", os.environ.get("AWS_REGION") or DEFAULT_REGION
        )
    if client_config is not None:
        botocore_session.set_default_client_config(client_config)
    return boto3.session.Session(botocore_session=botocore_session)


def error_reason(error: Exception) -> str:
    """Expose a useful SDK error code without logging arbitrary response content."""
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "AWS API error"))
    if isinstance(error.__cause__, Exception):
        return error_reason(error.__cause__)
    return type(error).__name__


def account_profile_name(account_id: str) -> str:
    return f"openhound-account-{account_id}"


def is_enabled(value: object) -> bool:
    """Parse a boolean AWS config value such as ``bloodhound_collect``."""
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def generated_config_file() -> Path:
    return default_config_directory() / "config"


def _profile_section(profile_name: str) -> str:
    return "default" if profile_name == "default" else f"profile {profile_name}"


def _write_source(
    config: configparser.RawConfigParser, profile: str, source: RuntimeSource
) -> None:
    section = config[_profile_section(profile)]
    if source.profile_name:
        section["source_profile"] = source.profile_name
    elif source.credential_source:
        section["credential_source"] = source.credential_source
    else:
        raise ConfigurationValueError(
            "runtime source must select a profile or credential_source"
        )


def generate_organization_config(
    directory: Path,
    *,
    management_account_id: str,
    accounts: list[dict[str, str]],
    member_role_name: str,
    member_role_source: MemberRoleSource,
    management_role_name: str | None,
    role_session_name: str,
    runtime_source: RuntimeSource,
    protected_config_paths: tuple[str | Path, ...] = (),
    source_profile_configs: Mapping[str, Mapping[str, str]] | None = None,
    source_sso_session_configs: Mapping[str, Mapping[str, str]] | None = None,
) -> Path:
    """Write a boto3 AWS config that encodes the assume-role chain to every account.

    ``management_role_name`` is the role the source identity assumes in the
    management account. ``None`` means the source identity already is the
    management identity, so no management hop is written. Members use the
    starting identity for ``source`` or the management profile for ``management``.
    Profiles to collect carry
    ``bloodhound_collect = true``; the management profile also carries
    ``bloodhound_organization_management = true``.
    """
    if member_role_source not in ("source", "management"):
        raise ConfigurationValueError("member_role_source must be source or management")
    for label, value in (
        ("member_role_name", member_role_name),
        ("role_session_name", role_session_name),
        ("management_account_id", management_account_id),
        ("management_role_name", management_role_name or "unset"),
    ):
        if not value or any(character in value for character in "\r\n"):
            raise ConfigurationValueError(f"Invalid {label} for generated AWS config")
    directory = directory.expanduser().resolve()
    config_path = directory / "config"
    bootstrap_path = directory / ".bootstrap-config"
    if config_path.is_symlink():
        raise ConfigurationValueError(
            f"Generated AWS config must not be a symbolic link: {config_path}"
        )
    protected = {Path(path).expanduser().resolve() for path in protected_config_paths}
    if config_path.resolve() in protected or bootstrap_path.resolve() in protected:
        raise ConfigurationValueError(
            "Generated AWS config directory must be separate from user AWS files"
        )

    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    if config_path.exists():
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        backup = directory / f"config.{stamp}.bak"
        shutil.copy2(config_path, backup)
        backup.chmod(0o600)

    config = configparser.RawConfigParser()
    for profile_name, profile_config in (source_profile_configs or {}).items():
        config[_profile_section(profile_name)] = {
            key: value
            for key, value in profile_config.items()
            if key not in STATIC_CREDENTIAL_KEYS
        }
    for session_name, session_config in (source_sso_session_configs or {}).items():
        config[f"sso-session {session_name}"] = dict(session_config)

    if runtime_source.web_identity_role_arn and runtime_source.web_identity_token_file:
        config[_profile_section(WEB_IDENTITY_PROFILE)] = {
            "role_arn": runtime_source.web_identity_role_arn,
            "web_identity_token_file": runtime_source.web_identity_token_file,
            "role_session_name": "openhound-runtime",
        }

    # Choose the management identity independently of the member path.
    member_source: RuntimeSource
    if management_role_name is not None:
        management_profile = MANAGEMENT_PROFILE
        config[_profile_section(management_profile)] = {
            "role_arn": f"arn:aws:iam::{management_account_id}:role/{management_role_name}",
            "role_session_name": role_session_name,
        }
        _write_source(config, management_profile, runtime_source)
        member_source = RuntimeSource(profile_name=management_profile)
    elif runtime_source.profile_name:
        # The source profile already is the management identity.
        management_profile = runtime_source.profile_name
        if not config.has_section(_profile_section(management_profile)):
            config[_profile_section(management_profile)] = {}
        member_source = RuntimeSource(profile_name=management_profile)
    else:
        # The bare runtime identity is the management identity. An empty
        # profile resolves through the SDK container and instance-metadata
        # providers; members cannot use it as a source_profile, so they take
        # the runtime credential_source. botocore skips environment credentials
        # for a named profile, so those cannot be the management identity.
        if runtime_source.credential_source == "Environment":
            raise ConfigurationValueError(
                "Environment credentials that already are the management identity "
                "cannot be written to an AWS config; put the credentials in a "
                "credentials_file and set collector_profile_name to its profile"
            )
        management_profile = MANAGEMENT_PROFILE
        config[_profile_section(management_profile)] = {}
        member_source = runtime_source

    if member_role_source == "source":
        member_source = runtime_source

    management_section = config[_profile_section(management_profile)]
    management_section[COLLECT_KEY] = "true"
    management_section[ORGANIZATION_MANAGEMENT_KEY] = "true"

    for account in accounts:
        account_id = account["Id"]
        if account_id == management_account_id:
            continue
        profile_name = account_profile_name(account_id)
        config[_profile_section(profile_name)] = {
            "role_arn": f"arn:aws:iam::{account_id}:role/{member_role_name}",
            "role_session_name": role_session_name,
        }
        _write_source(config, profile_name, member_source)
        config[_profile_section(profile_name)][COLLECT_KEY] = "true"

    fd, temporary_name = tempfile.mkstemp(prefix=".config-", dir=directory, text=True)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w") as handle:
            config.write(handle)
        temporary.chmod(0o600)
        temporary.replace(config_path)
    finally:
        primary_error = sys.exception()
        try:
            temporary.unlink(missing_ok=True)
        except OSError as cleanup_error:
            if primary_error is None:
                raise
            logging.getLogger(__name__).warning(
                "Cannot remove temporary AWS config after a write failure (%s); check the generated config directory permissions",
                type(cleanup_error).__name__,
            )
    bootstrap_path.unlink(missing_ok=True)
    return config_path
