from collections.abc import Iterator
from typing import Literal

from pydantic import ConfigDict, Field
from openhound_aws.graph import NodeProperties, Node, NodeTypes, Edge, EdgePath
from openhound.core.asset import EdgeDef, BaseAsset, NodeDef
from openhound_aws.main import app
from dataclasses import dataclass
import fnmatch


ENTITY_NODE_TYPES = {
    "User": NodeTypes.AWSUser.value,
    "Group": NodeTypes.AWSGroup.value,
    "Role": NodeTypes.AWSRole.value,
}


def flatten_principals(principal_obj: dict) -> list[str]:
    principals: list[str] = []
    for key, value in principal_obj.items():
        if isinstance(value, list):
            principals.extend(value)
        elif isinstance(value, str):
            principals.append(value)
        elif isinstance(value, dict):
            principals.extend(flatten_principals(value))
    return principals


@dataclass
class ExtendedProperties(NodeProperties):
    source_entity: str
    source_entity_type: str


@dataclass
class InlinePolicyNode(Node):
    properties: ExtendedProperties


@app.asset(
    description="AWS Inline policy asset, returns a node representing an AWS Inline Policy and edges to the entity it is attached to and any roles it allows to assume.",
    node=NodeDef(
        kind=NodeTypes.AWSInlinePolicy,
        icon="file-contract",
        description="AWS Inline Policy node",
    ),
    edges=[
        EdgeDef(
            start=NodeTypes.AWSUser,
            end=NodeTypes.AWSInlinePolicy,
            kind="AWSAttachesPolicy",
            description="IAM user uses inline policy",
        ),
        EdgeDef(
            start=NodeTypes.AWSGroup,
            end=NodeTypes.AWSInlinePolicy,
            kind="AWSAttachesPolicy",
            description="IAM group uses inline policy",
        ),
        EdgeDef(
            start=NodeTypes.AWSRole,
            end=NodeTypes.AWSInlinePolicy,
            kind="AWSAttachesPolicy",
            description="IAM role uses inline policy",
        ),
    ],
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

    def does_role_match(self, principals: list[str]) -> bool:
        for principal in principals:
            if f"{self.account_id}:root" in principal:
                return True
            elif fnmatch.fnmatch(principal, self.entity_arn):
                return True
        return False

    def verify_roles(self, roles: list) -> Iterator[Edge]:
        for role_arn, role_name, condition, principal in roles:
            match_principal = self.does_role_match(flatten_principals(principal))
            if match_principal:
                role_id = Node.guid(
                    name=role_arn,
                    node_type=NodeTypes.AWSRole,
                    account_id=self.account_id,
                    scope="us-east-1",
                )
                end = EdgePath(value=role_id, match_by="id")
                start_policy = EdgePath(value=self.as_node.id, match_by="id")
                yield Edge(kind="AWSAllowsAssume", start=start_policy, end=end)

    @property
    def _assume_roles(self) -> Iterator[Edge]:
        for statement in self.policy_document["Statement"]:
            if (
                statement["Action"] == "sts:AssumeRole"
                and statement["Effect"] == "Allow"
            ):
                get_roles = self._lookup.role_trusts(statement["Resource"])
                yield from self.verify_roles(get_roles)

    @property
    def _principal_guid(self) -> str:
        node_type = ENTITY_NODE_TYPES[self.entity_type]
        return Node.guid(
            name=self.entity_arn,
            node_type=node_type,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def _attaches_policy(self) -> Edge:
        start = EdgePath(value=self._principal_guid, match_by="id")
        end = EdgePath(value=self.as_node.id, match_by="id")
        return Edge(kind="AWSAttachesPolicy", start=start, end=end)

    @property
    def edges(self) -> Iterator[Edge]:
        yield self._attaches_policy
        yield from self._assume_roles

    @property
    def as_node(self) -> "InlinePolicyNode":
        properties = ExtendedProperties(
            arn=None,
            created_at=None,
            name=f"{self.entity_name}_{self.policy_name}",
            displayname=f"{self.entity_name}_{self.policy_name}",
            aws_account_id=self.account_id,
            aws_region="global",
            source_entity=self.entity_arn,
            source_entity_type=self.entity_type,
        )
        node = InlinePolicyNode(
            kinds=[NodeTypes.AWSInlinePolicy.value], properties=properties
        )
        return node
