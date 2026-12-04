"""Collection-stage AWS authentication.

Collection is driven entirely by an AWS config file: every profile marked
``bloodhound_collect = true`` is collected, and boto3 resolves each profile's
assume-role chain exactly as written. This module knows nothing about how the
config was produced; see ``openhound_aws.survey`` for organization surveys.
"""

import json
import logging
import re
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from threading import RLock

import botocore.session
from boto3.session import Session
from botocore.config import Config
from botocore.credentials import CanonicalNameCredentialSourcer, Credentials
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import BaseConfiguration, CredentialsConfiguration

from openhound_aws.collection_errors import (
    CollectionFailures,
    CollectionScope,
    bind_scope,
    error_category,
    record_failure,
)
from openhound_aws.collection_execution import preserve_control_flow
from openhound_aws.configure import (
    COLLECT_KEY,
    DEFAULT_REGION,
    ORGANIZATION_MANAGEMENT_KEY,
    RuntimeAuthMode,
    error_reason,
    is_enabled,
    sdk_session,
)
from openhound_aws.errors import OperationalError

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_REGION",
    "AWSAuth",
    "AWSCredentials",
    "SourceContext",
    "error_reason",
]

MAX_SESSION_WORKERS = 16

# Settings removed in 0.4.0, mapped to what replaces them.
REMOVED_SETTINGS = {
    "profile_name": "collector_profile_name, or a profile in aws_config_file",
    "profile_names": "an aws_config_file with one bloodhound_collect profile per account",
    "org_role_name": "collector_assumed_role_name",
    "org_role_session_name": "collector_assumed_role_session_name",
    "region_name": "nothing; every enabled region is collected",
    "include_management_account": "nothing; the management account is always collected",
    "source_account": 'member_role_source = "source", plus collector_profile_name for the starting identity',
    "auto_generate_config": "nothing; the survey runs when aws_config_file is unset",
    "generated_config_dir": "aws_config_file for a finished config, or source_config_file for survey input",
    "stop_after_config_generation": "survey_only",
    "config_file": "aws_config_file for a finished config, or source_config_file for survey input",
}


class ConfigurationError(OperationalError):
    """The AWS credentials section is invalid; collection cannot start."""


class CollectionAuthenticationError(OperationalError):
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
    """The ``[sources.aws.credentials]`` section.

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
    source_config_file: str | None = None
    member_role_source: str | None = None
    # None preserves whether defaults were explicitly configured, including false.
    runtime_auth_mode: RuntimeAuthMode | None = None
    survey_only: bool | None = None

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
        for name in self.get_resolvable_fields():
            value = getattr(self, name, None)
            if isinstance(value, str) and not value.strip():
                raise ConfigurationError(
                    f"sources.aws.credentials.{name} must not be blank"
                )
        if self.management_account_id is not None and not re.fullmatch(
            r"[0-9]{12}", self.management_account_id
        ):
            raise ConfigurationError(
                "management_account_id must contain exactly 12 digits"
            )
        for name in ("collector_assumed_role_name", "management_role_name"):
            value = getattr(self, name)
            if value is not None and not re.fullmatch(r"[\w+=,.@/-]{1,512}", value):
                raise ConfigurationError(
                    f"{name} must be a valid IAM role name or path"
                )
        if self.collector_assumed_role_session_name is not None and not re.fullmatch(
            r"[\w+=,.@-]{2,64}", self.collector_assumed_role_session_name
        ):
            raise ConfigurationError(
                "collector_assumed_role_session_name must be 2-64 valid STS session-name characters"
            )
        if self.runtime_auth_mode not in (
            None,
            "auto",
            "web_identity",
            "default_chain",
        ):
            raise ConfigurationError(
                "runtime_auth_mode must be auto, web_identity, or default_chain"
            )
        removed = [name for name in REMOVED_SETTINGS if getattr(self, name) is not None]
        if removed:
            details = "; ".join(
                f"{name} -> {REMOVED_SETTINGS[name]}" for name in removed
            )
            raise ConfigurationError(
                f"Removed AWS credential settings are configured: {details}"
            )
        survey_keys = (
            "management_account_id",
            "management_role_name",
            "collector_assumed_role_name",
            "collector_assumed_role_session_name",
            "collector_profile_name",
            "source_config_file",
            "member_role_source",
            "survey_only",
            "runtime_auth_mode",
        )
        configured = [key for key in survey_keys if getattr(self, key) is not None]
        if self.aws_config_file is not None and configured:
            raise ConfigurationError(
                "aws_config_file conflicts with survey settings: "
                + ", ".join(configured)
            )
        if (
            self.aws_config_file is None
            and configured
            and self.member_role_source not in ("source", "management")
        ):
            raise ConfigurationError(
                "member_role_source is required; use source or management"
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


def validate_collection_settings(
    max_pool_connections: int,
    connect_timeout: int,
    read_timeout: int,
    max_attempts: int,
) -> None:
    """Reject invalid connection limits before survey or profile authentication."""
    for name, value, minimum in (
        ("max_pool_connections", max_pool_connections, 1),
        ("connect_timeout", connect_timeout, 1),
        ("read_timeout", read_timeout, 1),
        ("max_attempts", max_attempts, 0),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ConfigurationError(
                f"sources.aws.{name} must be an integer >= {minimum}"
            )


def profile_session(
    config_file: Path,
    profile_name: str,
    *,
    credentials_file: str | None = None,
    client_config: Config | None = None,
    failures: CollectionFailures | None = None,
) -> Session:
    """Open a session for one profile of ``config_file``; boto3 resolves its chain."""
    session = sdk_session(
        profile_name,
        config_file=config_file,
        credentials_file=credentials_file,
        client_config=client_config,
    )
    if logger.isEnabledFor(logging.INFO):
        try:
            _log_profile_source(session, config_file, profile_name, credentials_file)
        except Exception as error:  # noqa: BLE001 - diagnostics must not discard a usable session
            preserve_control_flow(error)
            with bind_scope(
                CollectionScope(
                    failures=failures,
                    service="sts",
                    region="global",
                    resource=profile_name,
                )
            ):
                record_failure(error, operation="ResolveCredentialSource")

    return session


def _log_profile_source(
    session: Session,
    config_file: Path,
    profile_name: str,
    credentials_file: str | None,
) -> None:
    """Resolve the starting provider separately from the final assumed role."""
    profiles = session._session.full_config.get("profiles", {})
    root_name = profile_name
    visited: set[str] = set()
    while root_name not in visited:
        visited.add(root_name)
        root = profiles.get(root_name, {})
        parent = root.get("source_profile")
        if not parent:
            break
        root_name = parent
    else:
        # Let normal SDK authentication report an invalid profile chain.
        return

    credentials: Credentials | None
    credential_source = root.get("credential_source")
    if credential_source:
        runtime_session = sdk_session(
            None, config_file=config_file, credentials_file=credentials_file
        )
        resolver = runtime_session._session.get_component("credential_provider")
        credentials = CanonicalNameCredentialSourcer(
            resolver.providers
        ).source_credentials(credential_source)
        directive = f"credential_source = {credential_source}"
    else:
        root_session = (
            session
            if root_name == profile_name
            else sdk_session(
                root_name, config_file=config_file, credentials_file=credentials_file
            )
        )
        credentials = root_session.get_credentials()
        runtime_sources = {
            "iam-role": "Ec2InstanceMetadata",
            "container-role": "EcsContainer",
        }
        runtime_source = (
            runtime_sources.get(credentials.method) if credentials else None
        )
        directive = (
            f"credential_source = {runtime_source}"
            if runtime_source
            else f"source_profile = {root_name}"
        )
    if credentials is not None:
        logger.info(
            "AWS profile %s: boto3 credentials method = %s; root directive: %s",
            profile_name,
            credentials.method,
            directive,
        )


def read_profiles(
    config_file: Path, credentials_file: str | None = None
) -> dict[str, dict[str, str]]:
    """Return every profile boto3 sees in ``config_file``."""
    botocore_session = botocore.session.Session()
    botocore_session.set_config_variable("config_file", str(config_file))
    if credentials_file:
        botocore_session.set_config_variable(
            "credentials_file", str(Path(credentials_file).expanduser())
        )
    return dict(botocore_session.full_config.get("profiles", {}))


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
        max_attempts: int = 10,
    ):
        validate_collection_settings(
            max_pool_connections, connect_timeout, read_timeout, max_attempts
        )
        self.config_file = Path(config_file).expanduser()
        self.credentials_file = credentials_file
        self.endpoint_url = endpoint_url
        self._client_config = Config(
            max_pool_connections=max_pool_connections,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            retries={"max_attempts": max_attempts, "mode": "adaptive"},
        )
        self.failures = CollectionFailures()
        self._lock = RLock()
        self._loaded = False
        self._skipped: dict[str, str] = {}
        self._contexts: dict[str, SourceContext] = {}
        self._management_ctx: SourceContext | None = None

    def load(self) -> None:
        """Authenticate every collected profile; skip, with an error, any that fail.

        Collection continues with the profiles that authenticated, and fails
        only when none did.
        """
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

            def executor_failure(error: Exception, operation: str) -> None:
                preserve_control_flow(error)
                with bind_scope(
                    CollectionScope(
                        failures=self.failures, service="collector", region="global"
                    )
                ):
                    record_failure(error, operation=operation)

            executor = None
            futures: dict[str, Future[SourceContext]] = {}
            try:
                try:
                    executor = ThreadPoolExecutor(
                        max_workers=min(MAX_SESSION_WORKERS, len(collected))
                    )
                except Exception as error:  # noqa: BLE001 - synchronous authentication remains independent
                    executor_failure(error, "CreateExecutor")
                for name in collected:
                    future: Future[SourceContext] = Future()
                    try:
                        if executor is None:
                            future.set_result(self._open(name))
                        else:
                            future = executor.submit(self._open, name)
                    except Exception as error:  # noqa: BLE001 - skip only the failed profile
                        preserve_control_flow(error)
                        future.set_exception(error)
                    futures[name] = future
            finally:
                if executor is not None:
                    try:
                        executor.shutdown(wait=True)
                    except Exception as error:  # noqa: BLE001 - resolve every submitted future below
                        executor_failure(error, "ShutdownExecutor")

            for profile_name, future in futures.items():
                profile_error = future.exception()
                if profile_error is not None:
                    preserve_control_flow(profile_error)
                    role_arn = profiles[profile_name].get("role_arn", "")
                    parts = role_arn.split(":", 5)
                    account = parts[4] if len(parts) == 6 else ""
                    with bind_scope(
                        CollectionScope(
                            failures=self.failures,
                            service="sts",
                            account=account or "unknown",
                            region="global",
                            resource=role_arn or "unknown",
                        )
                    ):
                        record_failure(profile_error, operation="AuthenticateProfile")
                    self._skipped[account or profile_name] = error_category(
                        profile_error
                    )
                    logger.error(
                        "Skipping AWS profile %s: failed to authenticate (%s)%s",
                        profile_name,
                        error_category(profile_error),
                        "; AWS Organizations data is not collected"
                        if profile_name in management
                        else "",
                    )
                    continue

                context = future.result()
                existing = self._contexts.get(context.account_id)
                if existing is not None:
                    logger.warning(
                        "Skipping AWS profile %s: account %s is already collected "
                        "through profile %s",
                        profile_name,
                        context.account_id,
                        existing.profile_name,
                    )
                    continue

                self._contexts[context.account_id] = context
                if profile_name in management:
                    self._management_ctx = context

            if not self._contexts:
                raise CollectionAuthenticationError(
                    f"No AWS profile in {self.config_file} could authenticate; "
                    "nothing to collect. Check AWS profile credentials, refresh SSO or temporary credentials, and verify role trust and STS access"
                )
            self._loaded = True

    def log_summary(self, *, completed: bool = True) -> None:
        """Report the authentication inventory after the collection pipeline ends."""
        skipped = {
            account: reason
            for account, reason in self._skipped.items()
            if account not in self._contexts
        }
        affected = self.failures.accounts
        if any(key[0] == "source:BuildResources" for key in self.failures.calls):
            affected.update(self._contexts)
        outcome = (
            "unable to collect"
            if not completed
            else "partial"
            if self.failures.calls or skipped
            else "complete"
        )
        logger.info(
            "AWS collection %s",
            "unable to collect" if not completed else f"completed ({outcome})",
        )
        logger.info(
            "AWS collection summary: %s",
            json.dumps(
                {
                    "outcome": outcome,
                    "collected": list(self._contexts) if completed else [],
                    "complete": [a for a in self._contexts if a not in affected]
                    if completed
                    else [],
                    "partial": [a for a in self._contexts if a in affected]
                    if completed
                    else [],
                    "skipped": skipped,
                }
            ),
        )

        self.failures.log_summary()

    def _open(self, profile_name: str) -> SourceContext:
        session = profile_session(
            self.config_file,
            profile_name,
            credentials_file=self.credentials_file,
            client_config=self._client_config,
            failures=self.failures,
        )
        sts = session.client("sts", endpoint_url=self.endpoint_url)
        account_id = "unknown"
        try:
            account_id = sts.get_caller_identity()["Account"]
        finally:
            close = getattr(sts, "close", None)
            if callable(close):
                from openhound_aws.collection_execution import close_collection_resource

                with bind_scope(
                    CollectionScope(
                        failures=self.failures,
                        service="sts",
                        account=account_id,
                        region="global",
                        resource=profile_name,
                    )
                ):
                    close_collection_resource(close, "sts")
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
