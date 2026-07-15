from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.models.iam import evaluate_iam_principal_permissions
from openhound_aws.permission_edges import (
    PermissionEvaluationContext,
    PrincipalPermissionEvaluationContext,
    account_id,
    compose_permission_edges,
    permission_edge,
)


@dataclass
class UserProperties(NodeProperties):
    """Properties for an IAM user node.

    Attributes:
        user_name: Native IAM user name.
        create_date: Timestamp when the user was created.
        user_id: Native IAM user identifier.
        path: IAM path assigned to the user.
        password_last_used: Timestamp of the user's last console password use.
        tags: IAM tags formatted as `key=value` strings.
        permissions_boundary_arn: ARN of the permissions boundary applied to the user.
    """

    user_name: str
    create_date: str
    user_id: str
    path: str
    password_last_used: str | None = None
    tags: list[str] | None = None
    permissions_boundary_arn: str | None = None


class UserTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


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
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.GROUP,
            kind=ek.MEMBER_OF,
            description="IAM user is a member of IAM group",
        ),
        EdgeDef(
            start=nk.GROUP,
            end=nk.USER,
            kind=ek.HAS_MEMBER,
            description="IAM group has IAM user member",
        ),
    ],
)
class User(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:user"

    user_name: str = Field(alias="UserName")
    user_id: str = Field(alias="UserId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    password_last_used: datetime | None = Field(alias="PasswordLastUsed", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    group_list: list[str] = Field(alias="GroupList")
    tags: list[UserTags] | None = Field(alias="Tags", default_factory=list)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def as_node(self) -> AWSNode:
        properties = UserProperties(
            name=self.user_name,
            displayname=self.user_name,
            account_id=self.account_id,
            region="global",
            user_name=self.user_name,
            create_date=self.create_date.isoformat(),
            user_id=self.user_id,
            arn=self.arn,
            path=self.path,
            password_last_used=(
                self.password_last_used.isoformat() if self.password_last_used else None
            ),
            tags=self.tags_flat,
            permissions_boundary_arn=self._lookup.permission_boundary(self.arn),
            environmentid=account_node_id(self.account_id),
        )
        node = AWSNode(kinds=[nk.USER], properties=properties)
        return node

    @staticmethod
    def evaluate_permissions(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        if not context.resource_arn.endswith(":user/*"):
            return

        user_account_id = account_id(context.resource_arn)
        if user_account_id is None:
            return

        # Wildcard ARNs prove new-user coverage but do not identify graph nodes.
        context.consumed.update(context.permissions_by_kind)
        create_user = context.permissions_by_action.get("iam:CreateUser")
        grant_policy = context.permissions_by_action.get(
            "iam:AttachUserPolicy"
        ) or context.permissions_by_action.get("iam:PutUserPolicy")
        credentials = context.permissions_by_action.get(
            "iam:CreateAccessKey"
        ) or context.permissions_by_action.get("iam:CreateLoginProfile")
        if create_user is None or grant_policy is None or credentials is None:
            return

        yield permission_edge(
            ek.CAN_CREATE_AND_ACCESS_ADMIN_USER,
            context.start,
            EdgePath(value=account_node_id(user_account_id), match_by="id"),
            (create_user, grant_policy, credentials),
            composed=True,
            traversable=True,
        )

    @staticmethod
    def evaluate_principal_permissions(
        context: PrincipalPermissionEvaluationContext,
    ) -> Iterator[Edge]:
        yield from evaluate_iam_principal_permissions(context)

    @property
    def _resource_edges(self) -> Iterator[Edge]:
        yield from compose_permission_edges(
            self.as_node,
            self._lookup,
        )

    @property
    def _group_membership_edges(self) -> Iterator[Edge]:
        user_path = EdgePath(value=self.as_node.id, match_by="id")
        for group_name in self.group_list:
            group_arn = self._lookup.group(self.account_id, group_name)
            if group_arn:
                group_path = EdgePath(value=group_arn, match_by="id")
                yield Edge(kind=ek.MEMBER_OF, start=user_path, end=group_path)
                yield Edge(kind=ek.HAS_MEMBER, start=group_path, end=user_path)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._group_membership_edges
        yield from self._resource_edges
