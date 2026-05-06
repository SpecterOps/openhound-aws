from collections.abc import Iterator
from typing import Literal

from pydantic import ConfigDict, Field
from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound.core.asset import EdgeDef, BaseAsset, NodeDef
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from dataclasses import dataclass
import fnmatch
import json


ENTITY_NODE_TYPES = {
    "User": nk.USER,
    "Group": nk.GROUP,
    "Role": nk.ROLE,
}


def flatten_principals(principal_obj: dict | list | str | None) -> list[str]:
    principals: list[str] = []

    if principal_obj is None:
        return principals

    if isinstance(principal_obj, str):
        try:
            principal_obj = json.loads(principal_obj)
        except json.JSONDecodeError:
            return [principal_obj]

    if isinstance(principal_obj, list):
        for value in principal_obj:
            principals.extend(flatten_principals(value))
        return principals

    for value in principal_obj.values():
        if isinstance(value, list):
            principals.extend(flatten_principals(value))
        elif isinstance(value, str):
            principals.append(value)
        elif isinstance(value, dict):
            principals.extend(flatten_principals(value))
    return principals


@dataclass
class InlinePolicyProperties(NodeProperties):
    source_entity: str
    source_entity_type: str


@app.asset(
    description="AWS Inline policy asset, returns a node representing an AWS Inline Policy and edges to the entity it is attached to and any roles it allows to assume.",
    node=NodeDef(
        kind=nk.INLINE_POLICY,
        properties=InlinePolicyProperties,
        icon="file-contract",
        description="AWS Inline Policy node",
        color="#FB923C",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.INLINE_POLICY,
            kind=ek.CONTAINS,
            description="AWS account contains IAM inline policy",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.INLINE_POLICY,
            kind=ek.ATTACHES_POLICY,
            description="IAM user uses inline policy",
        ),
        EdgeDef(
            start=nk.GROUP,
            end=nk.INLINE_POLICY,
            kind=ek.ATTACHES_POLICY,
            description="IAM group uses inline policy",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.INLINE_POLICY,
            kind=ek.ATTACHES_POLICY,
            description="IAM role uses inline policy",
        ),
        EdgeDef(
            start=nk.INLINE_POLICY,
            end=nk.ROLE,
            kind=ek.ALLOWS_ASSUME,
            description="Inline policy allows assuming IAM role",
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
                role_id = AWSNode.guid(
                    name=role_arn,
                    node_type=nk.ROLE,
                    account_id=self.account_id,
                    scope="us-east-1",
                )
                end = EdgePath(value=role_id, match_by="id")
                start_policy = EdgePath(value=self.as_node.id, match_by="id")
                yield Edge(kind=ek.ALLOWS_ASSUME, start=start_policy, end=end)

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
        return AWSNode.guid(
            name=self.entity_arn,
            node_type=node_type,
            account_id=self.account_id,
            scope="us-east-1",
        )

    @property
    def _attaches_policy(self) -> Edge:
        start = EdgePath(value=self._principal_guid, match_by="id")
        end = EdgePath(value=self.as_node.id, match_by="id")
        return Edge(kind=ek.ATTACHES_POLICY, start=start, end=end)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield self._attaches_policy
        yield from self._assume_roles

    @property
    def as_node(self) -> AWSNode:
        properties = InlinePolicyProperties(
            arn=None,
            created_at=None,
            name=f"{self.entity_name}_{self.policy_name}",
            displayname=f"{self.entity_name}_{self.policy_name}",
            aws_account_id=self.account_id,
            aws_region="global",
            environmentid=account_node_id(self.account_id),
            source_entity=self.entity_arn,
            source_entity_type=self.entity_type,
        )
        node = AWSNode(kinds=[nk.INLINE_POLICY], properties=properties)
        return node
