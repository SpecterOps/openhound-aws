import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_arn,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.collection import ReadStatus
from openhound_aws.permissions.dispatcher import account_permission_edges


@dataclass
class AccountProperties(NodeProperties):
    """Properties for an AWS account node.

    Attributes:
        account_id: Native AWS account identifier.
        org_id: AWS Organizations organization ID containing the account.
        org_path: PrincipalOrgPaths-style hierarchy for the account.
        management_account_id: Management account ID for the organization.
        collected: OpenGraph property to indicate this account was a targetted collection.
    """

    account_id: str
    org_id: str | None = None
    org_path: str | None = None
    management_account_id: str | None = None
    collected: bool = True


@app.asset(
    description="AWS Account asset, returns a node representing the collected AWS account.",
    node=NodeDef(
        kind=nk.ACCOUNT,
        properties=AccountProperties,
        description="AWS account node",
        icon="cloud",
        color="#FF9900",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.ACCOUNT,
            kind=ek.HAS_EXTERNAL_ROLE_TRUST,
            description="AWS account has a role that trusts another AWS account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_GROUP,
            description="AWS user can create an IAM group in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_GROUP,
            description="AWS role can create an IAM group in the account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_OIDC_PROVIDER,
            description="AWS user can create an OIDC provider in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_OIDC_PROVIDER,
            description="AWS role can create an OIDC provider in the account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_ROLE,
            description="AWS user can create an IAM role in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_ROLE,
            description="AWS role can create an IAM role in the account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_SAML_PROVIDER,
            description="AWS user can create a SAML provider in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_SAML_PROVIDER,
            description="AWS role can create a SAML provider in the account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_USER,
            description="AWS user can create an IAM user in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_USER,
            description="AWS role can create an IAM user in the account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_LAMBDA_FUNCTION,
            description="AWS user can create a Lambda function in the account",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_LAMBDA_FUNCTION,
            description="AWS role can create a Lambda function in the account",
        ),
    ],
)
class Account(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "aws"
    resource_type: ClassVar[str] = "aws:account"

    arn: str | None = Field(alias="Arn", default=None)
    account_id: str = Field(alias="AccountId")
    account_name: str | None = Field(alias="Name", default=None)

    @property
    def as_node(self) -> AWSNode:
        organization_lookup = getattr(self._lookup, "account_organization", None)
        organization = (
            organization_lookup(self.account_id)
            if callable(organization_lookup)
            else None
        )
        org_id, org_path, management_account_id = organization or (None, None, None)
        account_name = self.account_name
        account_name_lookup = getattr(self._lookup, "organization_account_name", None)
        if not account_name and callable(account_name_lookup):
            account_name = account_name_lookup(self.account_id)
        account_name = account_name or self.account_id
        read_status = self.read_status_properties
        support_status_lookup = getattr(self._lookup, "account_s3_read_status", None)
        if callable(support_status_lookup):
            errors = json.loads(self.collection_errors)
            unknown = set(self.unknown_attributes)
            for support_errors, support_unknown, partial in support_status_lookup(
                self.account_id
            ):
                errors.extend(json.loads(support_errors))
                unknown.update(json.loads(support_unknown))
                read_status["collection_partial"] |= partial
            read_status["collection_errors"] = json.dumps(errors)
            read_status["unknown_attributes"] = sorted(unknown)
        properties = AccountProperties(
            **read_status,
            name=account_name,
            displayname=account_name,
            account_id=self.account_id,
            region="global",
            arn=account_arn(self.account_id),
            environmentid=account_node_id(self.account_id),
            org_id=org_id,
            org_path=org_path,
            management_account_id=management_account_id,
        )
        return AWSNode(kinds=[nk.ACCOUNT], properties=properties)

    @property
    def _external_role_trust_edges(self) -> Iterator[Edge]:
        start = EdgePath(value=self.as_node.id, match_by="id")
        for account_row in self._lookup.external_role_trust_accounts(self.account_id):
            trusted_account_id = (
                account_row[0] if isinstance(account_row, tuple) else account_row
            )
            if account_node_id(trusted_account_id) == start.value:
                continue
            yield Edge(
                kind=ek.HAS_EXTERNAL_ROLE_TRUST,
                start=start,
                end=EdgePath(value=account_node_id(trusted_account_id), match_by="id"),
            )

    @property
    def _account_permission_edges(self) -> Iterator[Edge]:
        """Generate all permission families through the shared account pass."""
        yield from account_permission_edges(self.account_id, self._lookup)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._external_role_trust_edges
        yield from self._account_permission_edges
