from collections.abc import Iterator

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import BaseAsset, EdgeDef  # type: ignore[import-untyped]
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge, EdgePath
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


@app.asset(
    description="AWS User to Group membership asset, returns edges representing the membership relationship between AWS Users and Groups.",
    edges=[
        EdgeDef(
            start=nk.USER,
            end=nk.GROUP,
            kind=ek.MEMBER_OF,
            description="User to Group membership",
        ),
        EdgeDef(
            start=nk.GROUP,
            end=nk.USER,
            kind=ek.HAS_MEMBER,
            description="Group has user member",
        ),
    ],
)
class UserGroupMembership(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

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
    def _member_of_edge(self):
        if self.user_arn == self.group_arn:
            return
        yield Edge(
            kind=ek.MEMBER_OF,
            start=EdgePath(value=self.user_arn, match_by="id"),
            end=EdgePath(value=self.group_arn, match_by="id"),
        )

    @property
    def _has_member_edge(self):
        if self.user_arn == self.group_arn:
            return
        yield Edge(
            kind=ek.HAS_MEMBER,
            start=EdgePath(value=self.group_arn, match_by="id"),
            end=EdgePath(value=self.user_arn, match_by="id"),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._has_member_edge
        yield from self._member_of_edge
