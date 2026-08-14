import logging
from dataclasses import dataclass
from threading import RLock
from typing import Iterator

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
    include_management_account: bool = False

    @property
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )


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
    def management_ctx(self) -> SourceContext:
        return self._context_for_profile(self._profile_names[0])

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

        if not self.is_org:
            return None

        ctx = self._assume_org_account_context(account_id)
        if ctx is not None:
            self._contexts[account_id] = ctx

        return ctx

    def _assume_org_account_context(self, account_id: str) -> SourceContext | None:
        credentials = self.organization_credentials
        if credentials is None:
            return None

        sts = self.management_ctx.session.client(
            "sts", endpoint_url=self.management_ctx.endpoint_url
        )
        role_arn = f"arn:aws:iam::{account_id}:role/{credentials.org_role_name}"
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
