"""Collection-stage AWS authentication.

Collection is driven entirely by an AWS config file: every profile marked
``bloodhound_collect = true`` is collected, and boto3 resolves each profile's
assume-role chain exactly as written. This module knows nothing about how the
config was produced; see ``openhound_aws.survey`` for organization surveys.
"""

import logging
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from threading import RLock

import boto3
import botocore.session
from boto3.session import Session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import BaseConfiguration, CredentialsConfiguration

from .configure import (
    COLLECT_KEY,
    ORGANIZATION_MANAGEMENT_KEY,
    RuntimeAuthMode,
    is_enabled,
)

logger = logging.getLogger(__name__)

DEFAULT_REGION = "us-east-1"
MAX_SESSION_WORKERS = 16

# Settings removed in 0.4.0, mapped to what replaces them.
REMOVED_SETTINGS = {
    "profile_name": "collector_profile_name, or a profile in aws_config_file",
    "profile_names": "an aws_config_file with one bloodhound_collect profile per account",
    "org_role_name": "collector_assumed_role_name",
    "org_role_session_name": "collector_assumed_role_session_name",
    "region_name": "nothing; every enabled region is collected",
    "include_management_account": "nothing; the management account is always collected",
    "source_account": "nothing; the source identity is collector_profile_name or the runtime identity",
    "auto_generate_config": "nothing; the survey runs when aws_config_file is unset",
    "generated_config_dir": "aws_config_file, to use a config from another location",
    "stop_after_config_generation": "survey_only",
    "config_file": "aws_config_file",
}


class ConfigurationError(RuntimeError):
    """The AWS credentials section is invalid; collection cannot start."""


class CollectionAuthenticationError(RuntimeError):
    """A required profile could not authenticate; collection cannot start."""


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    session: Session
    profile_name: str | None = None


@dataclass
class Rule:
    match: str
    include: bool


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
    """The ``[sources.source.aws.credentials]`` section.

    Collection reads ``aws_config_file``. When it is unset, the survey keys
    describe how to build one; ``openhound_aws.survey`` consumes them.
    """

    aws_config_file: str | None = None
    credentials_file: str | None = None
    endpoint_url: str | None = None

    management_account_id: str | None = None
    management_role_name: str | None = None
    collector_profile_name: str | None = None
    collector_assumed_role_name: str | None = None
    collector_assumed_role_session_name: str | None = None
    runtime_auth_mode: RuntimeAuthMode = "auto"
    survey_only: bool = False

    profile_name: str | None = None
    profile_names: list[str] | None = None
    org_role_name: str | None = None
    org_role_session_name: str | None = None
    region_name: str | None = None
    include_management_account: bool | None = None
    source_account: str | None = None
    auto_generate_config: bool | None = None
    generated_config_dir: str | None = None
    stop_after_config_generation: bool | None = None
    config_file: str | None = None

    def validate(self) -> None:
        removed = [name for name in REMOVED_SETTINGS if getattr(self, name) is not None]
        if removed:
            details = "; ".join(
                f"{name} -> {REMOVED_SETTINGS[name]}" for name in removed
            )
            raise ConfigurationError(
                f"Removed AWS credential settings are configured: {details}"
            )
        if self.aws_config_file is None and self.management_account_id is None:
            raise ConfigurationError(
                "Set aws_config_file to collect from an AWS config, or "
                "management_account_id to survey the organization and build one"
            )
        if self.aws_config_file is None and not self.collector_assumed_role_name:
            raise ConfigurationError(
                "collector_assumed_role_name is required to survey the organization"
            )


def profile_session(
    config_file: Path,
    profile_name: str,
    *,
    credentials_file: str | None = None,
) -> Session:
    """Open a session for one profile of ``config_file``; boto3 resolves its chain."""
    sdk_session = botocore.session.Session(profile=profile_name)
    sdk_session.set_config_variable("config_file", str(config_file))
    if credentials_file:
        sdk_session.set_config_variable(
            "credentials_file", str(Path(credentials_file).expanduser())
        )
    if sdk_session.get_config_variable("region") is None:
        sdk_session.set_config_variable("region", DEFAULT_REGION)
    return boto3.session.Session(botocore_session=sdk_session)


def read_profiles(
    config_file: Path, credentials_file: str | None = None
) -> dict[str, dict[str, str]]:
    """Return every profile boto3 sees in ``config_file``."""
    sdk_session = botocore.session.Session()
    sdk_session.set_config_variable("config_file", str(config_file))
    if credentials_file:
        sdk_session.set_config_variable(
            "credentials_file", str(Path(credentials_file).expanduser())
        )
    return dict(sdk_session.full_config.get("profiles", {}))


def error_reason(error: Exception) -> str:
    """Expose a useful SDK error code without logging arbitrary response content."""
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "AWS API error"))
    if isinstance(error.__cause__, Exception):
        return error_reason(error.__cause__)
    return type(error).__name__


class AWSAuth:
    """Account contexts for every ``bloodhound_collect`` profile of an AWS config.

    Sessions are opened lazily on first use, so building a source (for example
    during convert) never touches AWS.
    """

    def __init__(
        self,
        config_file: str | Path,
        *,
        credentials_file: str | None = None,
        endpoint_url: str | None = None,
        max_pool_connections: int = 50,
        connect_timeout: int = 15,
        read_timeout: int = 15,
        max_attempts: int = 3,
    ):
        self.config_file = Path(config_file).expanduser()
        self.credentials_file = credentials_file
        self.endpoint_url = endpoint_url
        self._client_config = Config(
            max_pool_connections=max_pool_connections,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            retries={"max_attempts": max_attempts, "mode": "standard"},
        )
        self._lock = RLock()
        self._loaded = False
        self._contexts: dict[str, SourceContext] = {}
        self._management_ctx: SourceContext | None = None

    def load(self) -> None:
        """Authenticate every collected profile; skip members that fail."""
        with self._lock:
            if self._loaded:
                return
            if not self.config_file.is_file():
                raise CollectionAuthenticationError(
                    f"AWS config file does not exist: {self.config_file}"
                )
            profiles = read_profiles(self.config_file, self.credentials_file)
            collected = [
                name
                for name, values in profiles.items()
                if is_enabled(values.get(COLLECT_KEY, ""))
            ]
            management = [
                name
                for name in collected
                if is_enabled(profiles[name].get(ORGANIZATION_MANAGEMENT_KEY, ""))
            ]
            if len(management) > 1:
                raise CollectionAuthenticationError(
                    f"More than one profile sets {ORGANIZATION_MANAGEMENT_KEY}: "
                    + ", ".join(management)
                )
            if not collected:
                raise CollectionAuthenticationError(
                    f"No profile in {self.config_file} sets {COLLECT_KEY} = true"
                )
            logger.info(
                "Collecting %s AWS profiles from %s", len(collected), self.config_file
            )

            with ThreadPoolExecutor(
                max_workers=min(MAX_SESSION_WORKERS, len(collected))
            ) as executor:
                results = list(executor.map(self._open, collected))

            for profile_name, result in zip(collected, results, strict=True):
                if isinstance(result, Exception):
                    if profile_name in management:
                        raise CollectionAuthenticationError(
                            f"Cannot authenticate the organization management profile "
                            f"{profile_name!r} in {self.config_file} "
                            f"({error_reason(result)}); check its assume-role chain"
                        )
                    logger.warning(
                        "Skipping AWS profile %s: failed to authenticate (%s)",
                        profile_name,
                        error_reason(result),
                    )
                    continue
                existing = self._contexts.get(result.account_id)
                if existing is not None:
                    logger.warning(
                        "Skipping AWS profile %s: account %s is already collected through profile %s",
                        profile_name,
                        result.account_id,
                        existing.profile_name,
                    )
                    continue
                self._contexts[result.account_id] = result
                if profile_name in management:
                    self._management_ctx = result

            self._loaded = True

    def _open(self, profile_name: str) -> SourceContext | Exception:
        try:
            session = profile_session(
                self.config_file,
                profile_name,
                credentials_file=self.credentials_file,
            )
            session._session.set_default_client_config(self._client_config)
            sts = session.client("sts", endpoint_url=self.endpoint_url)
            account_id = sts.get_caller_identity()["Account"]
        except (BotoCoreError, ClientError, KeyError, ValueError) as error:
            return error
        return SourceContext(
            account_id=account_id,
            endpoint_url=self.endpoint_url,
            session=session,
            profile_name=profile_name,
        )

    @property
    def contexts(self) -> tuple[SourceContext, ...]:
        """Contexts in collection order: the management account first."""
        self.load()
        ordered = list(self._contexts.values())
        if self._management_ctx is not None:
            ordered.remove(self._management_ctx)
            ordered.insert(0, self._management_ctx)
        return tuple(ordered)

    def iter_contexts(self) -> Iterator[SourceContext]:
        yield from self.contexts

    @property
    def management_ctx(self) -> SourceContext | None:
        """The profile marked as the organization management account, if any."""
        self.load()
        return self._management_ctx

    @property
    def organization_ctx(self) -> SourceContext | None:
        return self.management_ctx

    def context_for_account(self, account_id: str) -> SourceContext | None:
        self.load()
        return self._contexts.get(account_id)

    def __getitem__(self, account_id: str) -> SourceContext:
        ctx = self.context_for_account(account_id)
        if not ctx:
            raise KeyError(account_id)

        return ctx
