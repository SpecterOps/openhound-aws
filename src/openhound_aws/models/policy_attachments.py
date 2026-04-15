from collections.abc import Iterator
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr
from openhound_aws.graph import (
    NodeProperties,
    Node,
    NodeTypes,
    Edge,
    EdgePath,
    EdgeProperties,
)

from openhound_aws.lookup import AWSLookup
from openhound.core.asset import EdgeDef, BaseAsset
from openhound_aws.main import app
from dataclasses import dataclass

ENTITY_NODE_TYPES = {
    "User": "AWSUser",
    "Group": "AWSGroup",
    "Role": "AWSRole",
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
            start=NodeTypes.AWSUser,
            end=NodeTypes.AWSPolicy,
            kind="AWSAttachesPolicy",
            description="User attaches policy",
        ),
        EdgeDef(
            start=NodeTypes.AWSGroup,
            end=NodeTypes.AWSPolicy,
            kind="AWSAttachesPolicy",
            description="Group attaches policy",
        ),
        EdgeDef(
            start=NodeTypes.AWSRole,
            end=NodeTypes.AWSPolicy,
            kind="AWSAttachesPolicy",
            description="Role attaches policy",
        ),
    ],
)
class PolicyAttachment(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    policy_arn: str = Field(alias="PolicyArn")
    entity_type: Literal["User", "Group", "Role"] = Field(alias="EntityType")
    entity_name: str = Field(alias="EntityName")
    entity_id: str = Field(alias="EntityId")
    entity_arn: str | None = Field(alias="EntityArn", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    policy_document: dict = Field(alias="PolicyDocument")

    @property
    def _policy_guid(self) -> str:
        return Node.guid(
            name=self.policy_arn,
            node_type=NodeTypes.AWSPolicy,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def _principal_guid(self) -> str:
        lookup_arn = {
            "User": self._lookup.user,
            "Group": self._lookup.group,
            "Role": self._lookup.role,
        }
        node_type = ENTITY_NODE_TYPES[self.entity_type]
        source_key = lookup_arn[self.entity_type](self.entity_name)
        return Node.guid(
            name=source_key,
            node_type=node_type,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        start = EdgePath(value=self._principal_guid, match_by="id")
        end = EdgePath(value=self._policy_guid, match_by="id")
        properties = ExtendedAttachmentProperties(entity_type=self.entity_type)
        yield Edge(
            kind="AWSAttachesPolicy", start=start, end=end, properties=properties
        )
