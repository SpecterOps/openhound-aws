from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)

GROUP_PERMISSION_ACTIONS = frozenset(
    {
        "iam:AddUserToGroup",
        "iam:AttachGroupPolicy",
        "iam:DeleteGroup",
        "iam:DeleteGroupPolicy",
        "iam:DetachGroupPolicy",
        "iam:PutGroupPolicy",
        "iam:RemoveUserFromGroup",
    }
)


@dataclass
class GroupProperties(NodeProperties):
    """Properties for an IAM group node.

    Attributes:
        group_name: Native IAM group name.
        create_date: Timestamp when the group was created.
        group_id: Native IAM group identifier.
        path: IAM path assigned to the group.
    """

    group_name: str
    create_date: str
    group_id: str
    path: str


@app.asset(
    description="AWS Group asset, returns a node representing an AWS Group.",
    node=NodeDef(
        kind=nk.GROUP,
        properties=GroupProperties,
        icon="user-group",
        description="AWS Group node",
        color="#A78BFA",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.GROUP,
            kind=ek.CONTAINS,
            description="AWS account contains IAM group",
        ),
        *permission_edge_definitions("iam:group", GROUP_PERMISSION_ACTIONS),
    ],
)
class Group(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:group"

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    account_id: str | None = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> AWSNode:
        properties = GroupProperties(
            name=self.group_name,
            displayname=self.group_name,
            account_id=self.account_id,
            region="global",
            group_name=self.group_name,
            create_date=self.create_date.isoformat(),
            group_id=self.group_id,
            arn=self.arn,
            path=self.path,
            environmentid=account_node_id(self.account_id),
        )
        node = AWSNode(kinds=[nk.GROUP], properties=properties)
        return node

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = Permissions(self.arn, self._lookup)
        for candidate in permissions.identity_only_candidates(
            GROUP_PERMISSION_ACTIONS,
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges
