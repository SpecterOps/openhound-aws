from abc import ABC, abstractmethod

import boto3
from boto3.session import Session
from dlt.common.configuration import configspec
from dlt.common.configuration.specs import CredentialsConfiguration

AWS_ORG_ACCESS_ROLE = "OrganizationAccountAccessRole"


@configspec
class AWSCredentials(CredentialsConfiguration, ABC):
    region_name: str | None = "us-east-1"
    endpoint_url: str | None = None

    @property
    def credential(self) -> Session:
        return self.session

    @property
    @abstractmethod
    def auth(self) -> str: ...

    @property
    @abstractmethod
    def session(self) -> Session: ...


@configspec
class AWSProfileCredentials(AWSCredentials):
    profile_name: str | None = None

    @property
    def auth(self) -> str:
        return "profile"

    @property
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )


@configspec
class AWSOrganizationProfileCredentials(AWSCredentials):
    profile_name: str | None = None
    org_role_name: str = AWS_ORG_ACCESS_ROLE
    org_role_session_name: str = "openhound-aws-org-collection"
    include_management_account: bool = True
    org_account_ids: list[str] | None = None
    org_exclude_account_ids: list[str] | None = None

    @property
    def auth(self) -> str:
        return "organization_profile"

    @property
    def session(self) -> Session:
        return boto3.session.Session(
            profile_name=self.profile_name,
            region_name=self.region_name,
        )
