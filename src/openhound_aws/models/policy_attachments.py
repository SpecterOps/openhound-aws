from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from openhound.core.asset import BaseAsset, EdgeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    ConditionalEdgePath,
    Edge,
    EdgeProperties,
    PropertyMatch,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app

ENTITY_NODE_TYPES = {
    "User": nk.USER,
    "Group": nk.GROUP,
    "Role": nk.ROLE,
}


@dataclass
class ExtendedAttachmentProperties(EdgeProperties):
    entity_type: str


@dataclass
class PolicyAttachmentEdges(BaseModel):
    properties: ExtendedAttachmentProperties


@app.asset(
    description="AWS Policy Attachment asset, returns edges representing the attachment of AWS Managed and Customer Managed policies to IAM Users, Groups, and Roles.",
    edges=[
        EdgeDef(
            start=nk.USER,
            end=nk.POLICY,
            kind=ek.HAS_POLICY,
            description="User has policy",
        ),
        EdgeDef(
            start=nk.GROUP,
            end=nk.POLICY,
            kind=ek.HAS_POLICY,
            description="Group has policy",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.POLICY,
            kind=ek.HAS_POLICY,
            description="Role has policy",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.USER,
            kind=ek.ATTACHED_TO,
            description="Policy is attached to user",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.GROUP,
            kind=ek.ATTACHED_TO,
            description="Policy is attached to group",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.ROLE,
            kind=ek.ATTACHED_TO,
            description="Policy is attached to role",
        ),
    ],
)
class PolicyAttachment(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    policy_arn: str = Field(alias="PolicyArn")
    entity_type: Literal["User", "Group", "Role"] = Field(alias="EntityType")
    entity_name: str = Field(alias="EntityName")
    entity_id: str = Field(alias="EntityId")
    entity_arn: str | None = Field(alias="EntityArn", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    policy_name: str | None = Field(alias="PolicyName", default=None)
    # policy_document: dict = Field(alias="PolicyDocument")

    @property
    def _principal_arn(self) -> str | None:
        if self.entity_arn:
            return self.entity_arn

        lookup_arn = {
            "User": self._lookup.user,
            "Group": self._lookup.group,
            "Role": self._lookup.role,
        }
        return lookup_arn[self.entity_type](self.entity_name)

    @property
    def as_node(self) -> None:
        return None

    @property
    def _has_policy_edge(self):
        if self._principal_arn:
            yield Edge(
                kind=ek.HAS_POLICY,
                start=ConditionalEdgePath(
                    kind=ENTITY_NODE_TYPES[self.entity_type],
                    property_matchers=[
                        PropertyMatch(key="arn", value=self._principal_arn)
                    ],
                ),
                end=ConditionalEdgePath(
                    kind=nk.POLICY,
                    property_matchers=[PropertyMatch(key="arn", value=self.policy_arn)],
                ),
                properties=ExtendedAttachmentProperties(entity_type=self.entity_type),
            )

    @property
    def _attached_to_edge(self):
        if self._principal_arn:
            yield Edge(
                kind=ek.ATTACHED_TO,
                start=ConditionalEdgePath(
                    kind=nk.POLICY,
                    property_matchers=[PropertyMatch(key="arn", value=self.policy_arn)],
                ),
                end=ConditionalEdgePath(
                    kind=ENTITY_NODE_TYPES[self.entity_type],
                    property_matchers=[
                        PropertyMatch(key="arn", value=self._principal_arn)
                    ],
                ),
                properties=ExtendedAttachmentProperties(entity_type=self.entity_type),
            )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._attached_to_edge
        yield from self._has_policy_edge
