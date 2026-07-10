import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

import boto3
from boto3.session import Session
from botocore.exceptions import ClientError
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import CredentialsConfiguration

AWS_ORG_ACCESS_ROLE = "OrganizationAccountAccessRole"
logger = logging.getLogger(__name__)


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    region_name: str | None
    session: Session


@configspec
class AWSCredentials(CredentialsConfiguration, ABC):
    auth: str = ""
    region_name: str | None = "us-east-1"
    endpoint_url: str | None = None

    @property
    def credential(self) -> Session:
        return self.session

    @property
    @abstractmethod
    def session(self) -> Session: ...


@configspec
class AWSProfileCredentials(AWSCredentials):
    auth: Literal["profile"] = "profile"
    profile_name: str | None = None

    @property
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )


@configspec
class AWSOrganizationProfileCredentials(AWSCredentials):
    auth: Literal["organization_profile"] = "organization_profile"

    profile_name: str | None = None
    org_role_name: str = AWS_ORG_ACCESS_ROLE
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
        credentials: AWSProfileCredentials | AWSOrganizationProfileCredentials,
    ):
        self.credentials = credentials
        self.management_ctx = self._build_management_context()
        self._contexts = {self.management_ctx.account_id: self.management_ctx}

    @property
    def is_org(self) -> bool:
        return isinstance(self.credentials, AWSOrganizationProfileCredentials)

    def _build_management_context(self) -> SourceContext:
        session = self.credentials.session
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

        ctx = self._assume_org_account_context(account_id)
        if ctx is not None:
            self._contexts[account_id] = ctx

        return ctx

    def _assume_org_account_context(self, account_id: str) -> SourceContext | None:
        sts = self.management_ctx.session.client(
            "sts", endpoint_url=self.management_ctx.endpoint_url
        )
        role_arn = f"arn:aws:iam::{account_id}:role/{self.credentials.org_role_name}"
        try:
            response = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=self.credentials.org_role_session_name,
            )
            assumed = response["Credentials"]
            session = boto3.session.Session(
                aws_access_key_id=assumed["AccessKeyId"],
                aws_secret_access_key=assumed["SecretAccessKey"],
                aws_session_token=assumed["SessionToken"],
                region_name=self.credentials.region_name,
            )
            return SourceContext(
                account_id=account_id,
                session=session,
                endpoint_url=self.credentials.endpoint_url,
                region_name=self.credentials.region_name,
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
