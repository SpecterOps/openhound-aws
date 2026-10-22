import logging
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Literal

import boto3
import botocore.session
from boto3.session import Session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import BaseConfiguration, CredentialsConfiguration

from .configure import (
    WEB_IDENTITY_PROFILE,
    RuntimeAuthMode,
    RuntimeSource,
    default_config_directory,
    generate_organization_config,
    runtime_source_for_session,
    select_runtime_auth_mode,
)

logger = logging.getLogger(__name__)


@dataclass
class Rule:
    match: str
    include: bool


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    region_name: str | None
    session: Session


@configspec
class BucketPolicyRuleConfiguration(BaseConfiguration):
    include: bool = True
    match_bucket: str | None = None
    match_object: str | None = None


@configspec
class BucketPolicyConfiguration(BaseConfiguration):
    include: bool = False
    max_objects: int = 10
    rule: list[BucketPolicyRuleConfiguration] | None = None

    @property
    def rules(self) -> Iterator[BucketPolicyRuleConfiguration]:
        for value in self.rule or ():
            yield BucketPolicyRuleConfiguration.from_init_value(value)

    @property
    def bucket_whitelist(self) -> list[Rule]:
        bucket_rules = []
        for rule in self.rules:
            if rule.match_bucket:
                bucket_rules.append(Rule(match=rule.match_bucket, include=rule.include))
        return bucket_rules

    @property
    def object_whitelist(self) -> list[Rule]:
        object_rules = []
        for rule in self.rules:
            if rule.match_object:
                object_rules.append(Rule(match=rule.match_object, include=rule.include))
        return object_rules


@configspec
class AWSCredentials(CredentialsConfiguration):
    region_name: str | None = None
    endpoint_url: str | None = None
    config_file: str | None = None
    credentials_file: str | None = None


def profile_session(
    credentials: AWSCredentials,
    profile_name: str | None,
    *,
    config_file_override: str | Path | None = None,
) -> Session:
    """Select files per session, without mutating process-wide AWS environment."""
    config_file = config_file_override or credentials.config_file
    if config_file or credentials.credentials_file:
        sdk_session = botocore.session.Session()
        for variable, value in (
            ("config_file", config_file),
            ("credentials_file", credentials.credentials_file),
        ):
            if value:
                path = Path(value).expanduser().resolve()
                if variable == "config_file" and not path.is_file():
                    raise ValueError(f"AWS config file does not exist: {path}")
                sdk_session.set_config_variable(variable, str(path))
        return boto3.session.Session(
            profile_name=profile_name,
            region_name=credentials.region_name,
            botocore_session=sdk_session,
        )
    return boto3.session.Session(profile_name=profile_name, region_name=credentials.region_name)


class ManagementAuthenticationError(RuntimeError):
    """Fatal authentication failure checked before any DLT resource runs."""


class ConfigReviewRequired(RuntimeError):
    """Signal that config was generated and collection should stop for review."""


def error_reason(error: Exception) -> str:
    """Expose a useful SDK error code without logging arbitrary response content."""
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "AWS API error"))
    if isinstance(error.__cause__, Exception):
        return error_reason(error.__cause__)
    return type(error).__name__


@configspec
class AWSProfileCredentials(AWSCredentials):
    profile_name: str = None  # type: ignore[assignment]

    @property
    def session(self) -> Session:
        return profile_session(self, self.profile_name)


@configspec
class AWSMultiProfileCredentials(AWSCredentials):
    profile_names: list[str] = None  # type: ignore[assignment]


@configspec
class AWSOrganizationProfileCredentials(AWSCredentials):
    runtime_auth_mode: RuntimeAuthMode = "auto"
    auto_generate_config: bool = True
    stop_after_config_generation: bool = False
    generated_config_dir: str | None = None
    profile_name: str | None = None
    org_role_name: str = None  # type: ignore[assignment]
    org_role_session_name: str = "openhound-aws-org-collection"
    include_management_account: bool | None = None
    # Collect from a dedicated source account instead of the management
    # account: the profile credentials live in ``source_account``, which
    # assumes into the management account (org enumeration + its own
    # collection) and then into each child account.
    source_account: str | None = None
    management_account_id: str | None = None
    management_role_name: str | None = None

    @property
    def generated_directory(self) -> Path:
        return (
            Path(self.generated_config_dir).expanduser()
            if self.generated_config_dir
            else default_config_directory()
        )

    def runtime_auth_selection(self) -> Literal["web_identity", "default_chain"]:
        return select_runtime_auth_mode(self.runtime_auth_mode)

    def runtime_session(self, profile_name: str | None) -> Session:
        """Create the bootstrap session selected by runtime_auth_mode."""
        if self.runtime_auth_selection() == "web_identity":
            from .configure import WEB_IDENTITY_PROFILE, bootstrap_web_identity_config

            bootstrap = self.generated_directory / ".bootstrap-config"
            source = RuntimeSource(
                profile_name=WEB_IDENTITY_PROFILE,
                web_identity_role_arn=os.environ["AWS_ROLE_ARN"],
                web_identity_token_file=str(
                    Path(os.environ["AWS_WEB_IDENTITY_TOKEN_FILE"]).expanduser().resolve()
                ),
            )
            bootstrap_web_identity_config(bootstrap, source)
            return profile_session(
                self, WEB_IDENTITY_PROFILE, config_file_override=bootstrap
            )
        return profile_session(self, profile_name)

    @property
    def session(self) -> Session:
        return self.runtime_session(self.profile_name)

    @property
    def uses_source_account(self) -> bool:
        return self.source_account is not None

    @property
    def management_assume_role_name(self) -> str:
        """Role assumed in the management account (defaults to the org role)."""
        return self.management_role_name or self.org_role_name

    @property
    def collect_management_account(self) -> bool:
        """Whether the management account is itself a collection target.

        Source-account collection reaches the management account through the
        same assume-role path as every child, so it is collected by default;
        management-profile collection keeps the historical opt-in.
        """
        if self.include_management_account is None:
            return self.uses_source_account
        return self.include_management_account


class AWSAuth:
    def __init__(
        self,
        credentials: (
            AWSProfileCredentials
            | AWSMultiProfileCredentials
            | AWSOrganizationProfileCredentials
        ),
        max_pool_connections: int = 50,
        connect_timeout: int = 15,
        read_timeout: int = 15,
        max_attempts: int = 3,
    ):
        self.credentials = credentials
        self._client_config = Config(
            max_pool_connections=max_pool_connections,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            retries={"max_attempts": max_attempts, "mode": "standard"},
        )
        self._profile_names = self._get_profile_names()
        self._profile_contexts: dict[str | None, SourceContext] = {}
        self._profiles_by_account: dict[str, str | None] = {}
        self._contexts: dict[str, SourceContext] = {}
        self._management_ctx: SourceContext | None = None
        self._organization_accounts: list[dict[str, str]] | None = None
        self._account_names: dict[str, str] = {}
        self._generated_config_file: Path | None = None
        self._generated_management_profile: str | None = None
        self._generated_profiles: dict[str, str] = {}
        self._context_lock = RLock()

    def validate_management_authentication(self) -> None:
        """Resolve the organization inventory and generated role profiles up front."""
        credentials = self.organization_credentials
        if credentials is None:
            return
        try:
            ctx = self.management_ctx
            if (
                not credentials.uses_source_account
                and ctx.account_id == self.source_ctx.account_id
            ):
                # The organization-root strategy always establishes the
                # configured management role before enumerating accounts.
                assumed_ctx = self._assume_account_context(
                    ctx.account_id,
                    credentials.management_assume_role_name,
                    required=True,
                )
                if assumed_ctx is None:
                    raise RuntimeError("Management role assumption returned no session")
                ctx = assumed_ctx
                self._management_ctx = ctx
                self._contexts[ctx.account_id] = ctx
            identity = ctx.session.client("sts", endpoint_url=ctx.endpoint_url).get_caller_identity()
            if identity["Account"] != ctx.account_id:
                raise ValueError("Management account identity mismatch")
            self._organization_accounts = self._list_organization_accounts(ctx)
            self._account_names = {
                account["Id"]: account.get("Name", account["Id"])
                for account in self._organization_accounts
            }
            if credentials.auto_generate_config:
                self._generate_profiles(ctx)
            else:
                self._use_supplied_profiles(ctx)
        except (BotoCoreError, ClientError, OSError, RuntimeError, ValueError) as error:
            config_file = self._generated_config_file or credentials.config_file
            if config_file is None:
                config_file = os.environ.get("AWS_CONFIG_FILE")
            if config_file is None:
                config_file = (
                    credentials.generated_directory / "config"
                    if credentials.auto_generate_config
                    else Path.home() / ".aws" / "config"
                )
            credentials_file = credentials.credentials_file or os.environ.get("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials")
            raise ManagementAuthenticationError(
                "Cannot authenticate the AWS organization management account "
                f"{credentials.management_account_id or '(discovered from source identity)'} "
                f"using profile {credentials.profile_name or '(runtime identity)'} "
                f"({error_reason(error)}). Collection stopped before member-account collection. "
                f"Check AWS config {config_file} and credentials {credentials_file}, "
                "the runtime credential provider, and permission/trust to assume the management role; then retry."
            ) from None
        logger.info(
            "Authenticated AWS organization management account %s and discovered %s active accounts",
            ctx.account_id,
            len(self._organization_accounts),
        )
        if credentials.stop_after_config_generation:
            raise ConfigReviewRequired(
                f"Generated AWS config at {self._generated_config_file}. "
                "Review or edit it, then disable auto_generate_config and rerun collection."
            )

    def _use_supplied_profiles(self, management: SourceContext) -> None:
        """Use the documented generated-profile names from a user-owned config."""
        credentials = self.organization_credentials
        if credentials is None:
            return
        config_file = credentials.config_file or os.environ.get("AWS_CONFIG_FILE")
        if config_file is None:
            generated_config = credentials.generated_directory / "config"
            config_file = str(
                generated_config
                if generated_config.is_file()
                else Path.home() / ".aws" / "config"
            )
        self._generated_config_file = Path(config_file).expanduser().resolve()
        runtime = self.source_ctx
        self._generated_profiles = {
            account["Id"]: f"openhound-account-{account['Id']}"
            for account in self._organization_accounts or []
            if account["Id"] != management.account_id
        }
        if runtime.account_id != management.account_id:
            self._generated_management_profile = "openhound-management"
            generated_management = self._context_for_generated_profile(
                management.account_id, self._generated_management_profile
            )
            self._management_ctx = generated_management
            self._contexts[management.account_id] = generated_management

    def _list_organization_accounts(
        self, management: SourceContext
    ) -> list[dict[str, str]]:
        client = management.session.client(
            "organizations", endpoint_url=management.endpoint_url
        )
        accounts = []
        paginator = client.get_paginator("list_accounts")
        for page in paginator.paginate():
            for account in page.get("Accounts", []):
                account_id = account.get("Id")
                status = account.get("Status") or account.get("State")
                if account_id and status == "ACTIVE":
                    accounts.append(account)
        return accounts

    def _source_profile_config(
        self, profile_name: str | None
    ) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
        if profile_name is None or profile_name == WEB_IDENTITY_PROFILE:
            return {}, {}
        session = botocore.session.Session()
        if self.credentials.config_file:
            session.set_config_variable(
                "config_file", str(Path(self.credentials.config_file).expanduser())
            )
        if self.credentials.credentials_file:
            session.set_config_variable(
                "credentials_file",
                str(Path(self.credentials.credentials_file).expanduser()),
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
                raise ValueError(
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
                    raise ValueError(
                        f"AWS source profile {current_name!r} references missing SSO session {sso_session!r}"
                    )
                copied_sso_sessions[sso_session] = session_config
        return copied_profiles, copied_sso_sessions

    def _generate_profiles(self, management: SourceContext) -> None:
        credentials = self.organization_credentials
        if credentials is None:
            return
        runtime = self.source_ctx
        auth_mode = credentials.runtime_auth_selection()
        runtime_source = runtime_source_for_session(
            runtime.session,
            profile_name=credentials.profile_name,
            auth_mode=auth_mode,
        )
        management_is_source = (
            credentials.uses_source_account
            and runtime.account_id == management.account_id
        )
        source_profiles, source_sso_sessions = self._source_profile_config(
            runtime_source.profile_name
        )
        config_file, management_profile, profiles = generate_organization_config(
            credentials.generated_directory,
            management_account_id=management.account_id,
            accounts=self._organization_accounts or [],
            member_role_name=credentials.org_role_name,
            management_role_name=credentials.management_assume_role_name,
            role_session_name=credentials.org_role_session_name,
            region_name=credentials.region_name,
            runtime_source=runtime_source,
            management_is_source=management_is_source,
            children_use_management_profile=not credentials.uses_source_account,
            protected_config_paths=(
                credentials.config_file
                or os.environ.get("AWS_CONFIG_FILE")
                or Path.home() / ".aws" / "config",
                credentials.credentials_file
                or os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
                or Path.home() / ".aws" / "credentials",
            ),
            source_profile_configs=source_profiles,
            source_sso_session_configs=source_sso_sessions,
        )
        self._generated_config_file = config_file
        self._generated_management_profile = management_profile
        self._generated_profiles = profiles
        if management_profile:
            generated_management = self._context_for_generated_profile(
                management.account_id, management_profile
            )
            self._management_ctx = generated_management
            self._contexts[management.account_id] = generated_management

    def _context_for_generated_profile(
        self, account_id: str, profile_name: str
    ) -> SourceContext:
        if self._generated_config_file is None:
            raise RuntimeError("Generated AWS config is not ready")
        session = profile_session(
            self.credentials,
            profile_name,
            config_file_override=self._generated_config_file,
        )
        self._configure_session(session)
        context = self._build_context(session)
        if context.account_id != account_id:
            raise ValueError(
                f"Generated AWS profile {profile_name!r} resolved to account "
                f"{context.account_id}, expected {account_id}"
            )
        return context

    @property
    def seed_contexts(self) -> tuple[SourceContext, ...]:
        return tuple(self.iter_seed_contexts())

    def iter_seed_contexts(self) -> Iterator[SourceContext]:
        for profile_name in self._profile_names:
            try:
                yield self._context_for_profile(profile_name)

            except (BotoCoreError, ClientError) as error:
                if isinstance(self.credentials, AWSMultiProfileCredentials):
                    logger.warning(
                        "Skipping AWS profile %r: failed to authenticate: %s",
                        profile_name,
                        error_reason(error),
                    )
                    continue

                raise RuntimeError(
                    f"Failed to authenticate AWS profile {profile_name!r}: {error_reason(error)}"
                ) from error

    @property
    def source_ctx(self) -> SourceContext:
        """Context holding the configured credentials.

        This is the identity every cross-account ``sts:AssumeRole`` is made
        from: the management account by default, or the configured
        ``source_account``.
        """
        context = self._context_for_profile(self._profile_names[0])
        credentials = self.organization_credentials
        if (
            credentials is not None
            and credentials.source_account
            and context.account_id != credentials.source_account
        ):
            raise ValueError(
                f"AWS profile {credentials.profile_name!r} resolves to account "
                f"{context.account_id}, not the configured source_account "
                f"{credentials.source_account}"
            )

        return context

    @property
    def management_ctx(self) -> SourceContext:
        """Context for the organization's management account."""
        credentials = self.organization_credentials
        if credentials is None:
            return self.source_ctx

        return self._management_ctx_from_source(credentials)

    @property
    def organization_ctx(self) -> SourceContext | None:
        if isinstance(self.credentials, AWSMultiProfileCredentials):
            return None
        return self.management_ctx

    @property
    def organization_credentials(
        self,
    ) -> AWSOrganizationProfileCredentials | None:
        if isinstance(self.credentials, AWSOrganizationProfileCredentials):
            return self.credentials
        return None

    @property
    def is_org(self) -> bool:
        return self.organization_credentials is not None

    def _get_profile_names(self) -> tuple[str | None, ...]:
        if not isinstance(self.credentials, AWSMultiProfileCredentials):
            return (self.credentials.profile_name,)

        # Deduplicate the profiles while preserving the configured fan-out order.
        profile_names = tuple(dict.fromkeys(self.credentials.profile_names or ()))
        if not profile_names or any(
            not profile_name.strip() for profile_name in profile_names
        ):
            raise ValueError("AWS profile names must not be empty")

        return profile_names

    def _context_for_profile(self, profile_name: str | None) -> SourceContext:
        with self._context_lock:
            context = self._profile_contexts.get(profile_name)
            if context is not None:
                return context

            bootstrap_path = None
            if (
                isinstance(self.credentials, AWSOrganizationProfileCredentials)
                and self.credentials.runtime_auth_selection() == "web_identity"
            ):
                bootstrap_path = self.credentials.generated_directory / ".bootstrap-config"
            session = (
                self.credentials.runtime_session(profile_name)
                if isinstance(self.credentials, AWSOrganizationProfileCredentials)
                else profile_session(self.credentials, profile_name)
            )
            logger.info(
                "Using AWS profile %s; config=%s credentials=%s",
                profile_name or "(runtime identity)",
                self.credentials.config_file or os.environ.get("AWS_CONFIG_FILE", "~/.aws/config"),
                self.credentials.credentials_file or os.environ.get("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
            )
            self._configure_session(session)
            try:
                context = self._build_context(session)
            finally:
                if bootstrap_path:
                    bootstrap_path.unlink(missing_ok=True)

            if context.account_id in self._profiles_by_account:
                existing_profile = self._profiles_by_account[context.account_id]
                raise ValueError(
                    f"AWS profiles {existing_profile!r} and {profile_name!r} resolve "
                    f"to the same account {context.account_id}"
                )

            self._profiles_by_account[context.account_id] = profile_name
            self._profile_contexts[profile_name] = context
            self._contexts[context.account_id] = context
            return context

    def _build_context(self, session: Session) -> SourceContext:
        sts = session.client("sts", endpoint_url=self.credentials.endpoint_url)
        account_id = sts.get_caller_identity()["Account"]
        return SourceContext(
            account_id=account_id,
            session=session,
            endpoint_url=self.credentials.endpoint_url,
            region_name=self.credentials.region_name,
        )

    def context_for_account(self, account_id: str) -> SourceContext | None:
        if account_id in self._contexts:
            return self._contexts[account_id]

        credentials = self.organization_credentials
        if credentials is None:
            return None

        profile_name = self._generated_profiles.get(account_id)
        if profile_name:
            try:
                context = self._context_for_generated_profile(account_id, profile_name)
            except (BotoCoreError, ClientError, RuntimeError, ValueError) as error:
                logger.warning(
                    "Skipping AWS account %s (%s): failed to authenticate (%s)",
                    account_id,
                    self._account_names.get(account_id, "unknown name"),
                    error_reason(error),
                )
                return None
            self._contexts[account_id] = context
            return context

        # The management account may carry its own role name, so never let it
        # fall through to the child-account assume-role path.
        if credentials.management_account_id == account_id:
            return self.management_ctx

        ctx = self._assume_org_account_context(account_id)
        if ctx is not None:
            self._contexts[account_id] = ctx

        return ctx

    def _management_ctx_from_source(
        self,
        credentials: AWSOrganizationProfileCredentials,
    ) -> SourceContext:
        """Assume into the management account from the source account."""
        with self._context_lock:
            if self._management_ctx is not None:
                return self._management_ctx

            source = self.source_ctx
            account_id = self._management_account_id(credentials, source)
            context: SourceContext | None
            if account_id == source.account_id:
                context = source
            elif not credentials.management_assume_role_name:
                raise RuntimeError(
                    "AWS runtime identity is outside the management account and "
                    "management_role_name is not configured"
                )
            else:
                try:
                    context = self._assume_account_context(
                        account_id, credentials.management_assume_role_name, required=True
                    )
                except (BotoCoreError, ClientError) as error:
                    raise RuntimeError(
                        f"Cannot authenticate management account {account_id} "
                        f"({error_reason(error)}); organization collection cannot continue"
                    ) from error

            if context is None:
                raise RuntimeError(
                    f"Failed to assume {credentials.management_assume_role_name!r} "
                    f"in management account {account_id} from source account "
                    f"{source.account_id}: organization collection cannot continue"
                )

            self._contexts[account_id] = context
            self._management_ctx = context
            return context

    def _management_account_id(
        self,
        credentials: AWSOrganizationProfileCredentials,
        source: SourceContext,
    ) -> str:
        """Return the management account ID, discovering it when unconfigured."""
        if credentials.management_account_id:
            return credentials.management_account_id

        organizations = source.session.client(
            "organizations", endpoint_url=source.endpoint_url
        )
        try:
            organization = organizations.describe_organization().get("Organization")
        except (BotoCoreError, ClientError) as error:
            raise RuntimeError(
                "Failed to discover the organization's management account from "
                f"source account {source.account_id}: {error_reason(error)}. Set "
                "management_account_id to skip discovery"
            ) from error

        account_id = (organization or {}).get("MasterAccountId")
        if not account_id:
            raise RuntimeError(
                f"Source account {source.account_id} is not part of an AWS "
                "Organization; set management_account_id to name the "
                "management account explicitly"
            )

        return account_id

    def _assume_org_account_context(self, account_id: str) -> SourceContext | None:
        credentials = self.organization_credentials
        if credentials is None:
            return None

        return self._assume_account_context(account_id, credentials.org_role_name)

    def _assume_account_context(
        self,
        account_id: str,
        role_name: str,
        *,
        required: bool = False,
    ) -> SourceContext | None:
        credentials = self.organization_credentials
        if credentials is None:
            return None

        source = self.source_ctx
        sts = source.session.client("sts", endpoint_url=source.endpoint_url)
        role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
        try:
            response = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=credentials.org_role_session_name,
            )
            assumed = response["Credentials"]
            session = boto3.session.Session(
                aws_access_key_id=assumed["AccessKeyId"],
                aws_secret_access_key=assumed["SecretAccessKey"],
                aws_session_token=assumed["SessionToken"],
                region_name=credentials.region_name,
            )
            self._configure_session(session)
            return SourceContext(
                account_id=account_id,
                session=session,
                endpoint_url=credentials.endpoint_url,
                region_name=credentials.region_name,
            )

        except ClientError as e:
            if required:
                raise
            logger.warning(
                "Skipping AWS account %s: failed to assume %s: %s",
                account_id,
                role_arn,
                error_reason(e),
            )
            return None

    def _configure_session(self, session: Session) -> None:
        session._session.set_default_client_config(self._client_config)

    def __getitem__(self, account_id: str) -> SourceContext:
        ctx = self.context_for_account(account_id)
        if not ctx:
            raise KeyError(account_id)

        return ctx
