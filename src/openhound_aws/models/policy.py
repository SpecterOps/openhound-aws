from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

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

# from openhound.core.models.entries import Edge, EdgePath
from openhound_aws.main import app

ENTITY_NODE_TYPES = {
    "User": nk.USER,
    "Group": nk.GROUP,
    "Role": nk.ROLE,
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


@app.asset(
    description="AWS IAM policy asset, returns a node representing an AWS Managed or Customer Managed IAM Policy.",
    node=NodeDef(
        kind=nk.POLICY,
        properties=PolicyProperties,
        description="AWS IAM policy node",
        icon="file-contract",
        color="#FACC15",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.POLICY,
            kind=ek.CONTAINS,
            description="AWS account contains IAM policy",
            ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.RESOURCE,
            kind=ek.CAN_ACTION,
            description="IAM policy grants actions on AWS resource",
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
                end_id = AWSNode.guid(
                    rec["arn"], nk.RESOURCE, rec["account"], rec["region"]
                )
                end_path = EdgePath(value=end_id, match_by="id")
                yield Edge(kind=ek.CAN_ACTION, start=start_path, end=end_path)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._has_permissions

    @property
    def as_node(self) -> AWSNode:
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
        node = AWSNode(kinds=[nk.POLICY], properties=properties)
        return node
