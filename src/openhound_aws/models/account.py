from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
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
from openhound_aws.permissions import (
    permission_edge,
    permission_edge_definitions,
    primitive_edge_candidate,
)

ACCOUNT_PERMISSION_ACTIONS = frozenset(
    {
        "cloudformation:CreateStack",
        "cloudformation:CreateStackSet",
        "ec2:RequestSpotInstances",
        "ec2:RunInstances",
        "eks:CreateNodegroup",
        "iam:CreateGroup",
        "iam:CreateOpenIDConnectProvider",
        "iam:CreateRole",
        "iam:CreateSAMLProvider",
        "iam:CreateUser",
        "kms:ListKeys",
        "lambda:CreateFunction",
        "s3:ListAllMyBuckets",
        "s3:PutAccountPublicAccessBlock",
        "ssm:CreateAssociation",
        "ssm:CreateDocument",
        "ssm:StartAutomationExecution",
    }
)


@dataclass
class AccountProperties(NodeProperties):
    """Properties for an AWS account node.

    Attributes:
        account_id: Native AWS account identifier.
        org_id: AWS Organizations organization ID containing the account.
        org_path: PrincipalOrgPaths-style hierarchy for the account.
        management_account_id: Management account ID for the organization.
    """

    account_id: str
    org_id: str | None = None
    org_path: str | None = None
    management_account_id: str | None = None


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
        *permission_edge_definitions("aws:account", ACCOUNT_PERMISSION_ACTIONS),
    ],
)
class Account(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "aws"
    resource_type: ClassVar[str] = "aws:account"

    arn: str | None = Field(alias="Arn", default=None)
    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> AWSNode:
        org_id, org_path, management_account_id = self._lookup.account_organization(
            self.account_id
        )
        properties = AccountProperties(
            name=self.account_id,
            displayname=self.account_id,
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
        for trusted_account_id in self._lookup.external_role_trust_accounts(
            self.account_id
        ):
            yield Edge(
                kind=ek.HAS_EXTERNAL_ROLE_TRUST,
                start=start,
                end=EdgePath(
                    value=account_node_id(trusted_account_id), match_by="id"
                ),
            )

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        for permission in self._lookup.permissions_for_account(self.account_id):
            if (
                permission.action not in ACCOUNT_PERMISSION_ACTIONS
                or permission.principal_account_id != self.account_id
            ):
                continue
            candidate = primitive_edge_candidate(permission)
            if candidate is not None:
                yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._external_role_trust_edges
        yield from self._permission_edges
