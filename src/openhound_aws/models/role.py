from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    ConditionalEdgePath,
    Edge,
    EdgePath,
    NodeProperties,
    PropertyMatch,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND, SERVICE_TO_NODE_KIND
from openhound_aws.main import app


@dataclass
class RoleProperties(NodeProperties):
    role_id: str
    path: str
    description: Optional[str] = None
    assume_role_policy: Optional[dict] = None


@app.asset(
    description="AWS Role asset, returns a node representing an AWS Role.",
    node=NodeDef(
        kind=nk.ROLE,
        properties=RoleProperties,
        description="AWS role",
        icon="id-badge",
        color="#F472B6",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.ROLE,
            kind=ek.CONTAINS,
            description="AWS account contains IAM role",
        )
    ],
)
class Role(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    role_name: str = Field(alias="RoleName")
    role_id: str = Field(alias="RoleId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    assume_role_policy_document: Optional[dict] = Field(
        alias="AssumeRolePolicyDocument", default=None
    )
    description: Optional[str] = Field(alias="Description", default=None)
    account_id: Optional[str] = Field(alias="AccountId", default=None)

    @property
    def as_node(self) -> AWSNode:
        properties = RoleProperties(
            name=self.role_name,
            displayname=self.role_name,
            aws_account_id=self.account_id,
            role_id=self.role_id,
            aws_region="global",
            arn=self.arn,
            path=self.path,
            # assume_role_policy=self.assume_role_policy_document,
            description=self.description,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
        )
        node = AWSNode(kinds=[nk.ROLE], properties=properties)
        return node

    @property
    def _resource_edges(self) -> Iterator[Edge]:
        start = EdgePath(value=self.as_node.id, match_by="id")
        for resource_arn, permissions in self._lookup.effective_principal_permissions(
            self.arn
        ):
            resource_type = self._lookup.get_resource_type(resource_arn)
            resource_kind = SERVICE_TO_NODE_KIND.get(resource_type, nk.RESOURCE)
            for permission in permissions:
                edge_kind = ACTION_TO_EDGE_KIND.get(permission)
                yield Edge(
                    kind=edge_kind,
                    start=start,
                    end=ConditionalEdgePath(
                        kind=resource_kind,
                        property_matchers=[
                            PropertyMatch(key="arn", value=resource_arn)
                        ],
                    ),
                )

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._resource_edges
