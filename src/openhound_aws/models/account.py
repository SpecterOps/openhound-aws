from collections.abc import Iterable, Iterator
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
from openhound_aws.permissions.dispatcher import (
    account_eks_permission_edges,
    account_final_permission_edges,
    account_kms_permission_edges,
    account_permission_edge_definitions,
    account_permission_edges,
    account_principal_permission_edges,
    account_role_permission_edges,
)
from openhound_aws.permissions.edges import finalized_permission_edges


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
    collected: str = True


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
        *account_permission_edge_definitions(),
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
        organization_lookup = getattr(self._lookup, "account_organization", None)
        organization = (
            organization_lookup(self.account_id)
            if callable(organization_lookup)
            else None
        )
        org_id, org_path, management_account_id = organization or (None, None, None)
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
        for account_row in self._lookup.external_role_trust_accounts(self.account_id):
            trusted_account_id = (
                account_row[0] if isinstance(account_row, tuple) else account_row
            )
            yield Edge(
                kind=ek.HAS_EXTERNAL_ROLE_TRUST,
                start=start,
                end=EdgePath(value=account_node_id(trusted_account_id), match_by="id"),
            )

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project finalized permissions targeting an AWS account."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def _final_permission_edges(self) -> Iterator[Edge]:
        """Dispatch this account's principals' finalized permissions."""
        yield from account_final_permission_edges(self.account_id, self._lookup)

    @property
    def _principal_permission_edges(self) -> Iterator[Edge]:
        """Generate principal-scoped composite and STS-self permissions."""
        yield from account_principal_permission_edges(self.account_id, self._lookup)

    @property
    def _eks_permission_edges(self) -> Iterator[Edge]:
        """Generate account-batched EKS capability edges."""
        yield from account_eks_permission_edges(self.account_id, self._lookup)

    @property
    def _role_permission_edges(self) -> Iterator[Edge]:
        """Generate resource-policy-aware permissions targeting account roles."""
        yield from account_role_permission_edges(self.account_id, self._lookup)

    @property
    def _kms_permission_edges(self) -> Iterator[Edge]:
        """Generate resource-policy-aware permissions targeting account KMS keys."""
        yield from account_kms_permission_edges(self.account_id, self._lookup)

    @property
    def _account_permission_edges(self) -> Iterator[Edge]:
        """Generate all permission families through the shared account pass."""
        yield from account_permission_edges(self.account_id, self._lookup)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._external_role_trust_edges
        yield from self._account_permission_edges
