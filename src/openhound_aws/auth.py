import logging
from dataclasses import dataclass

import boto3
from boto3.session import Session
from botocore.exceptions import BotoCoreError, ClientError
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import CredentialsConfiguration

logger = logging.getLogger(__name__)


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    region_name: str | None
    session: Session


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
    ):
        self.credentials = credentials
        self._seed_contexts = self._build_seed_contexts()
        self._contexts = {
            context.account_id: context for context in self._seed_contexts
        }

    @property
    def seed_contexts(self) -> tuple[SourceContext, ...]:
        return self._seed_contexts

    @property
    def management_ctx(self) -> SourceContext:
        return self._seed_contexts[0]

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

    def _build_seed_contexts(self) -> tuple[SourceContext, ...]:
        if not isinstance(self.credentials, AWSMultiProfileCredentials):
            return (self._build_context(self.credentials.session),)

        # Deduplicate the profiles
        profile_names = set(self.credentials.profile_names or ())
        contexts: list[SourceContext] = []
        profiles_by_account: dict[str, str] = {}
        for profile_name in profile_names:
            try:
                session = boto3.session.Session(
                    profile_name=profile_name,
                    region_name=self.credentials.region_name,
                )
                context = self._build_context(session)

            except (BotoCoreError, ClientError) as error:
                raise RuntimeError(
                    f"Failed to authenticate AWS profile {profile_name!r}: {error}"
                ) from error

            existing_profile = profiles_by_account.get(context.account_id)
            if existing_profile is not None:
                raise ValueError(
                    f"AWS profiles {existing_profile} and {profile_name} resolve to the same"
                    f"account {context.account_id}"
                )
            profiles_by_account[context.account_id] = profile_name
            contexts.append(context)

        return tuple(contexts)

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

    def __getitem__(self, account_id: str) -> SourceContext:
        ctx = self.context_for_account(account_id)
        if not ctx:
            raise KeyError(account_id)

        return ctx
