from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


@dataclass
class InlinePolicyProperties(NodeProperties):
    source_entity: str
    source_entity_type: str


@app.asset(
    description="AWS Inline policy asset, returns a node representing an AWS Inline Policy and its attachment to an IAM principal.",
    # node=NodeDef(
    #     kind=nk.INLINE_POLICY,
    #     properties=InlinePolicyProperties,
    #     icon="file-contract",
    #     description="AWS Inline Policy node",
    #     color="#FB923C",
    # ),
    # edges=[
    #     EdgeDef(
    #         start=nk.ACCOUNT,
    #         end=nk.INLINE_POLICY,
    #         kind=ek.CONTAINS,
    #         description="AWS account contains IAM inline policy",
    #     ),
    #     EdgeDef(
    #         start=nk.USER,
    #         end=nk.INLINE_POLICY,
    #         kind=ek.HAS_POLICY,
    #         description="IAM user has inline policy",
    #     ),
    #     EdgeDef(
    #         start=nk.GROUP,
    #         end=nk.INLINE_POLICY,
    #         kind=ek.HAS_POLICY,
    #         description="IAM group has inline policy",
    #     ),
    #     EdgeDef(
    #         start=nk.ROLE,
    #         end=nk.INLINE_POLICY,
    #         kind=ek.HAS_POLICY,
    #         description="IAM role has inline policy",
    #     ),
    #     EdgeDef(
    #         start=nk.INLINE_POLICY,
    #         end=nk.USER,
    #         kind=ek.ATTACHED_TO,
    #         description="Inline policy is attached to IAM user",
    #     ),
    #     EdgeDef(
    #         start=nk.INLINE_POLICY,
    #         end=nk.GROUP,
    #         kind=ek.ATTACHED_TO,
    #         description="Inline policy is attached to IAM group",
    #     ),
    #     EdgeDef(
    #         start=nk.INLINE_POLICY,
    #         end=nk.ROLE,
    #         kind=ek.ATTACHED_TO,
    #         description="Inline policy is attached to IAM role",
    #     ),
    # ],
)
class InlinePolicy(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    entity_type: Literal["User", "Group", "Role"] = Field(alias="EntityType")
    entity_name: str = Field(alias="EntityName")
    entity_id: str = Field(alias="EntityId")
    entity_arn: str = Field(alias="EntityArn")
    policy_name: str = Field(alias="PolicyName")
    policy_document: dict = Field(alias="PolicyDocument")
    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> AWSNode | None:
        # properties = InlinePolicyProperties(
        #     arn=None,
        #     name=f"{self.entity_name}_{self.policy_name}",
        #     displayname=f"{self.entity_name}_{self.policy_name}",
        #     account_id=self.account_id,
        #     region="global",
        #     environmentid=account_node_id(self.account_id),
        #     source_entity=self.entity_arn,
        #     source_entity_type=self.entity_type,
        # )
        # node = AWSNode(kinds=[nk.INLINE_POLICY, nk.POLICY], properties=properties)
        # return node
        return None

    @property
    def _principal_path(self) -> EdgePath:
        return EdgePath(value=self.entity_arn, match_by="id")

    @property
    def _has_policy(self) -> Edge:
        end = EdgePath(value=self.as_node.id, match_by="id")
        return Edge(kind=ek.HAS_POLICY, start=self._principal_path, end=end)

    @property
    def _attached_to(self) -> Edge:
        start = EdgePath(value=self.as_node.id, match_by="id")
        return Edge(kind=ek.ATTACHED_TO, start=start, end=self._principal_path)

    @property
    def edges(self) -> Iterator[Edge]:
        # yield account_contains(self.as_node)
        # yield self._has_policy
        # yield self._attached_to
        yield from ()
