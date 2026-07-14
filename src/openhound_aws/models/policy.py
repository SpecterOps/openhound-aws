import fnmatch
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    ConditionalEdgePath,
    Edge,
    EdgePath,
    NodeProperties,
    PropertyMatch,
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

RESOURCE_NODE_TYPES = {
    "iam:group": nk.GROUP,
    "iam:policy": nk.POLICY,
    "iam:role": nk.ROLE,
    "iam:user": nk.USER,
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
    """Properties for an IAM managed policy node.

    Attributes:
        policy_name: Native IAM managed policy name.
        create_date: Timestamp when the policy was created.
        policy_id: Native IAM policy identifier.
        path: IAM path assigned to the policy.
        default_version_id: Default policy version identifier.
        attachment_count: Number of entities attached to the policy.
        is_aws_managed: Whether AWS owns and manages the policy.
        is_attachable: Whether the policy can be attached to an IAM principal.
        update_date: Timestamp when the policy was last updated.
        policy_document: JSON-encoded default policy document.
    """

    policy_name: str
    create_date: str
    policy_id: str
    path: str
    default_version_id: str
    attachment_count: int
    is_aws_managed: bool
    is_attachable: bool | None = None
    update_date: str | None = None
    policy_document: str | None = None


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
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.ROLE,
            kind=ek.CAN_ACTION,
            description="IAM policy grants actions on AWS role",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.USER,
            kind=ek.CAN_ACTION,
            description="IAM policy grants actions on AWS user",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.GROUP,
            kind=ek.CAN_ACTION,
            description="IAM policy grants actions on AWS group",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.POLICY,
            kind=ek.CAN_ACTION,
            description="IAM policy grants actions on AWS policy",
        ),
        EdgeDef(
            start=nk.POLICY,
            end=nk.ROLE,
            kind=ek.ALLOWS_ASSUME,
            description="IAM policy allows assuming IAM role",
        ),
    ],
)
class Policy(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:policy"

    policy_name: str = Field(alias="PolicyName")
    policy_id: str = Field(alias="PolicyId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    default_version_id: str = Field(alias="DefaultVersionId")
    attachment_count: int = Field(alias="AttachmentCount")
    is_attachable: bool | None = Field(alias="IsAttachable", default=None)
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

    @staticmethod
    def _statement_values(statement: dict, key: str) -> list[str]:
        value = statement.get(key)
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value]
        return [str(value)]

    @property
    def _statements(self) -> list[dict]:
        statements = self.policy_document["Statement"]
        if isinstance(statements, list):
            return statements
        return [statements]

    @staticmethod
    def _allows_action(statement: dict, action: str) -> bool:
        return any(
            fnmatch.fnmatch(action.lower(), statement_action.lower())
            for statement_action in Policy._statement_values(statement, "Action")
        )

    @property
    def _has_permissions(self) -> Iterator[Edge]:
        start_path = EdgePath(value=self.as_node.id, match_by="id")
        for statement in self._statements:
            impacted_resources = self._impacted_resources(
                self._statement_values(statement, "Resource")
            )
            for rec in impacted_resources:
                end_path = ConditionalEdgePath(
                    kind=RESOURCE_NODE_TYPES.get(rec["resource_type"], nk.RESOURCE),
                    property_matchers=[PropertyMatch(key="arn", value=rec["arn"])],
                )
                yield Edge(kind=ek.CAN_ACTION, start=start_path, end=end_path)

    @property
    def _assume_roles(self) -> Iterator[Edge]:
        start_path = EdgePath(value=self.as_node.id, match_by="id")
        for statement in self._statements:
            if statement.get("Effect") != "Allow" or not self._allows_action(
                statement, "sts:AssumeRole"
            ):
                continue

            for rec in self._impacted_resources(
                self._statement_values(statement, "Resource")
            ):
                if rec["resource_type"] != "iam:role":
                    continue

                end_path = ConditionalEdgePath(
                    kind=nk.ROLE,
                    property_matchers=[PropertyMatch(key="arn", value=rec["arn"])],
                )
                yield Edge(kind=ek.ALLOWS_ASSUME, start=start_path, end=end_path)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._has_permissions
        yield from self._assume_roles

    @property
    def as_node(self) -> AWSNode:
        properties = PolicyProperties(
            name=self.policy_name,
            displayname=self.policy_name,
            account_id=self.account_id,
            region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            policy_name=self.policy_name,
            create_date=self.create_date.isoformat(),
            policy_id=self.policy_id,
            path=self.path,
            default_version_id=self.default_version_id,
            attachment_count=self.attachment_count,
            is_aws_managed=self.is_aws_managed,
            is_attachable=self.is_attachable,
            update_date=(self.update_date.isoformat() if self.update_date else None),
            policy_document=json.dumps(self.policy_document),
        )
        node = AWSNode(kinds=[nk.POLICY], properties=properties)
        return node
