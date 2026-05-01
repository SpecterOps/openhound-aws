from collections.abc import Iterator
from datetime import datetime

from pydantic import ConfigDict, Field
from openhound_aws.graph import (
    Edge,
    EdgePath,
    Node,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk

# from openhound.core.models.entries import Edge, EdgePath
from openhound_aws.main import app
from dataclasses import dataclass

ENTITY_NODE_TYPES = {
    "User": nk.AWS_USER,
    "Group": nk.AWS_GROUP,
    "Role": nk.AWS_ROLE,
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
class PolicyProperties(NodeProperties):
    is_aws_managed: bool


@dataclass
class PolicyNode(Node):
    properties: PolicyProperties


@app.asset(
    description="AWS IAM policy asset, returns a node representing an AWS Managed or Customer Managed IAM Policy.",
    node=NodeDef(
        kind=nk.AWS_POLICY,
        properties=PolicyProperties,
        description="AWS IAM policy node",
        icon="file-contract",
    ),
    edges=[
        EdgeDef(
            start=nk.AWS_ACCOUNT,
            end=nk.AWS_POLICY,
            kind=ek.AWS_CONTAINS,
            description="AWS account contains IAM policy",
        )
    ],
)
class Policy(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_id: str = Field(alias="PolicyId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    default_version_id: str = Field(alias="DefaultVersionId")
    attachment_count: int = Field(alias="AttachmentCount")
    create_date: datetime = Field(alias="CreateDate")
    update_date: datetime | None = Field(alias="UpdateDate", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    is_aws_managed: bool = Field(alias="IsAWSManaged")
    policy_document: dict = Field(alias="PolicyDocument")

    def _impacted_resources(self, resources: list[str]) -> list[dict]:
        all_resources = []
        for resource in resources:
            find_resources = self._lookup.allowed_resources(resource)
            for resource_arn, region, resource_type, account in find_resources:
                all_resources.append(
                    {
                        "arn": resource_arn,
                        "region": region,
                        "resource_type": resource_type,
                        "account": account,
                    }
                )
        return all_resources

    @property
    def _has_permissions(self) -> Iterator[Edge]:
        start_path = EdgePath(value=self.as_node.id, match_by="id")
        for statement in self.policy_document["Statement"]:
            resources = statement.get("Resource")
            resources = resources if isinstance(resources, list) else [resources]
            impacted_resources = self._impacted_resources(resources)
            for rec in impacted_resources:
                end_id = Node.guid(
                    rec["arn"], nk.AWS_RESOURCE, rec["account"], rec["region"]
                )
                end_path = EdgePath(value=end_id, match_by="id")
                yield Edge(kind=ek.AWS_CAN_ACTION, start=start_path, end=end_path)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def as_node(self) -> "PolicyNode":
        properties = PolicyProperties(
            name=self.policy_name,
            displayname=self.policy_name,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=self.create_date,
            is_aws_managed=self.is_aws_managed,
        )
        node = PolicyNode(kinds=[nk.AWS_POLICY], properties=properties)
        return node
