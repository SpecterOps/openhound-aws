from collections.abc import Iterator
from dataclasses import dataclass, replace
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
from openhound_aws.permissions.base import Permissions, PrincipalPermissions
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.principal_permissions import (
    principal_composite_edge_definitions,
    principal_composite_edges,
)

USER_PERMISSION_ACTIONS = frozenset(
    {
        "iam:AttachUserPolicy",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:CreateServiceSpecificCredential",
        "iam:CreateVirtualMFADevice",
        "iam:DeactivateMFADevice",
        "iam:DeleteAccessKey",
        "iam:DeleteLoginProfile",
        "iam:DeleteSSHPublicKey",
        "iam:DeleteServiceSpecificCredential",
        "iam:DeleteUser",
        "iam:DeleteUserPermissionsBoundary",
        "iam:DeleteUserPolicy",
        "iam:DeleteVirtualMFADevice",
        "iam:DetachUserPolicy",
        "iam:EnableMFADevice",
        "iam:PutUserPermissionsBoundary",
        "iam:PutUserPolicy",
        "iam:ResetServiceSpecificCredential",
        "iam:ResyncMFADevice",
        "iam:UpdateAccessKey",
        "iam:UpdateLoginProfile",
        "iam:UpdateSSHPublicKey",
        "iam:UploadSSHPublicKey",
    }
)
USER_SELF_PERMISSION_ACTIONS = frozenset(
    {"sts:GetFederationToken", "sts:GetSessionToken"}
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
        EdgeDef(
            start=nk.USER,
            end=nk.USER,
            kind=ek.CAN_GET_FEDERATION_TOKEN,
            description="IAM user can request a federated user token",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.USER,
            kind=ek.CAN_GET_SESSION_TOKEN,
            description="IAM user can request a session token",
        ),
        *principal_composite_edge_definitions(nk.USER),
        *permission_edge_definitions("iam:user", USER_PERMISSION_ACTIONS),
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

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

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
    def _resource_permission_edges(self) -> Iterator[Edge]:
        permissions = Permissions(self.arn, self._lookup, USER_PERMISSION_ACTIONS)
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def _sts_self_permission_edges(self) -> Iterator[Edge]:
        permissions = PrincipalPermissions(
            self.arn,
            self._lookup,
            USER_SELF_PERMISSION_ACTIONS,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(
                replace(
                    candidate,
                    resource_arn=self.arn,
                    resource_type=self.resource_type,
                )
            )

    @property
    def _principal_composite_edges(self) -> Iterator[Edge]:
        permissions = PrincipalPermissions(self.arn, self._lookup)
        yield from principal_composite_edges(
            self._lookup,
            self.arn,
            permissions.permissions,
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._group_membership_edges
        yield from self._resource_permission_edges
        # yield from self._sts_self_permission_edges
        # yield from self._principal_composite_edges
