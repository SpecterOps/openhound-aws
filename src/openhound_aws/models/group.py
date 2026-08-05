from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge_definitions,
)

GROUP_PERMISSION_ACTIONS = actions_for_resource_type("iam:group") - {"iam:CreateGroup"}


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
    inline_policies: list[str] | None = None


class GroupPolicy(BaseModel):
    policy_name: str = Field(alias="PolicyName")
    policy_document: dict = Field(alias="PolicyDocument")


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
    group_policy_list: list[GroupPolicy] = Field(
        alias="GroupPolicyList", default_factory=list
    )

    @property
    def as_node(self) -> AWSNode:
        properties = GroupProperties(
            name=f"{self.account_id}:{self.group_name}",
            displayname=self.group_name,
            account_id=self.account_id,
            region="global",
            group_name=self.group_name,
            create_date=self.create_date.isoformat(),
            group_id=self.group_id,
            arn=self.arn,
            path=self.path,
            environmentid=account_node_id(self.account_id),
            inline_policies=[
                policy.model_dump_json() for policy in self.group_policy_list
            ],
        )
        node = AWSNode(kinds=[nk.GROUP], properties=properties)
        return node

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project finalized permissions targeting an IAM group."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
