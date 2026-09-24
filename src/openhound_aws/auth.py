import logging
from collections.abc import Iterator
from dataclasses import dataclass
from threading import RLock

import boto3
from boto3.session import Session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import BaseConfiguration, CredentialsConfiguration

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
    region_name: str | None = "us-east-1"
    endpoint_url: str | None = None


@configspec
class AWSProfileCredentials(AWSCredentials):
    profile_name: str = None  # type: ignore[assignment]

    @property
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )


@configspec
class AWSMultiProfileCredentials(AWSCredentials):
    profile_names: list[str] = None  # type: ignore[assignment]


@configspec
class AWSOrganizationProfileCredentials(AWSCredentials):
    profile_name: str = None  # type: ignore[assignment]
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
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )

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
        self._context_lock = RLock()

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
                        error,
                    )
                    continue

                raise RuntimeError(
                    f"Failed to authenticate AWS profile {profile_name!r}: {error}"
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
        if credentials is None or not credentials.uses_source_account:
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

            session = boto3.session.Session(
                profile_name=profile_name,
                region_name=self.credentials.region_name,
            )
            self._configure_session(session)
            context = self._build_context(session)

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
            else:
                context = self._assume_account_context(
                    account_id, credentials.management_assume_role_name
                )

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
                f"source account {source.account_id}: {error}. Set "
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
            logger.warning(
                "Skipping AWS account %s: failed to assume %s: %s",
                account_id,
                role_arn,
                e,
            )
            return None

    def _configure_session(self, session: Session) -> None:
        session._session.set_default_client_config(self._client_config)

    def __getitem__(self, account_id: str) -> SourceContext:
        ctx = self.context_for_account(account_id)
        if not ctx:
            raise KeyError(account_id)

        return ctx
