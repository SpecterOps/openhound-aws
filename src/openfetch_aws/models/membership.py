from collections.abc import Iterator

from pydantic import BaseModel, ConfigDict, Field
from openfetch_aws.graph import NodeTypes, Node, Edge, EdgePath
from openfetch.core.asset import EdgeDef, BaseAsset
from openfetch_aws.main import app
from dataclasses import dataclass


@app.asset(
    description="AWS User to Group membership asset, returns edges representing the membership relationship between AWS Users and Groups.",
    edges=[
        EdgeDef(
            start=NodeTypes.AWSUser,
            end=NodeTypes.AWSGroup,
            kind="AWSMemberOf",
            description="User to Group membership",
        )
    ],
)
class UserGroupMembership(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    user_name: str = Field(alias="UserName")
    user_arn: str = Field(alias="UserArn")
    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    group_arn: str = Field(alias="GroupArn")
    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> None:
        return None

    @property
    def _user_id(self) -> str:
        return Node.guid(
            name=self.user_arn,
            node_type=NodeTypes.AWSUser,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def _group_id(self) -> str:
        return Node.guid(
            name=self.group_arn,
            node_type=NodeTypes.AWSGroup,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def edges(self) -> Iterator[Edge]:
        start = EdgePath(value=self._user_id, match_by="id")
        end = EdgePath(value=self._group_id, match_by="id")
        yield Edge(kind="AWSMemberOf", start=start, end=end)
