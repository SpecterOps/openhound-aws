from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar, Optional

from dlt.common.libs.pydantic import DltConfig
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
class UserProperties(NodeProperties):
    user_id: str
    path: str
    password_last_used: Optional[datetime] = None


@app.asset(
    description="AWS User asset, returns a node representing an AWS User.",
    node=NodeDef(
        kind=nk.USER,
        properties=UserProperties,
        description="AWS User node",
        icon="user",
        color="#38BDF8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.USER,
            kind=ek.CONTAINS,
            description="AWS account contains IAM user",
        )
    ],
)
class User(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    user_name: str = Field(alias="UserName")
    user_id: str = Field(alias="UserId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    password_last_used: datetime | None = Field(alias="PasswordLastUsed", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    group_list: list[str] = Field(alias="GroupList")

    @property
    def as_node(self) -> AWSNode:
        properties = UserProperties(
            name=self.user_name,
            displayname=self.user_name,
            aws_account_id=self.account_id,
            aws_region="global",
            user_id=self.user_id,
            arn=self.arn,
            path=self.path,
            password_last_used=self.password_last_used,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
        )
        node = AWSNode(kinds=[nk.USER], properties=properties)
        return node

    @property
    def _resource_edges(self) -> Iterator[Edge]:
        start = EdgePath(value=self.as_node.id, match_by="id")
        for resource_arn, permissions in self._lookup.effective_principal_permissions(
            self.arn
        ):
            resource_type = self._lookup.get_resource_type(resource_arn)
            resource_kind = SERVICE_TO_NODE_KIND.get(resource_type, nk.RESOURCE)
            emitted_edge_kinds = set()
            for permission in permissions:
                edge_kind = ACTION_TO_EDGE_KIND.get(permission)
                if edge_kind and edge_kind not in emitted_edge_kinds:
                    emitted_edge_kinds.add(edge_kind)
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
