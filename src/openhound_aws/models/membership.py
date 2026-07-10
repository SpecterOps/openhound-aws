from collections.abc import Iterator

from openhound.core.asset import BaseAsset, EdgeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import ConditionalEdgePath, Edge, PropertyMatch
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
        yield Edge(
            kind=ek.MEMBER_OF,
            start=ConditionalEdgePath(
                kind=nk.USER,
                property_matchers=[PropertyMatch(key="arn", value=self.user_arn)],
            ),
            end=ConditionalEdgePath(
                kind=nk.GROUP,
                property_matchers=[PropertyMatch(key="arn", value=self.group_arn)],
            ),
        )

    @property
    def _has_member_edge(self):
        yield Edge(
            kind=ek.HAS_MEMBER,
            start=ConditionalEdgePath(
                kind=nk.GROUP,
                property_matchers=[PropertyMatch(key="arn", value=self.group_arn)],
            ),
            end=ConditionalEdgePath(
                kind=nk.USER,
                property_matchers=[PropertyMatch(key="arn", value=self.user_arn)],
            ),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._has_member_edge
        yield from self._member_of_edge
