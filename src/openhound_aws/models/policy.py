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
    Edge,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk

from openhound_aws.main import app
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)

POLICY_PERMISSION_ACTIONS = actions_for_resource_type("iam:policy")


@dataclass
class PolicyProperties(NodeProperties):
    """Properties for an IAM managed policy node.

    Attributes:
        policy_name: Native IAM managed policy name.
        create_date: Timestamp when the policy was created.
        policy_id: Native IAM policy identifier.
        path: IAM path assigned to the policy.
        default_version_id: Default policy version identifier.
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
        *permission_edge_definitions("iam:policy", POLICY_PERMISSION_ACTIONS),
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
    is_attachable: bool | None = Field(alias="IsAttachable", default=None)
    create_date: datetime = Field(alias="CreateDate")
    update_date: datetime | None = Field(alias="UpdateDate", default=None)
    account_id: str | None = Field(alias="AccountId", default=None)
    is_aws_managed: bool = Field(alias="IsAWSManaged")
    policy_document: dict = Field(alias="PolicyDocument")

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        if not self.is_aws_managed:
            yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = Permissions(self.arn, self._lookup, POLICY_PERMISSION_ACTIONS)
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges

    @property
    def _environment_account_id(self) -> str | None:
        if not self.is_aws_managed:
            return self.account_id

        return self._lookup.collection_environment_account() or self.account_id

    @property
    def as_node(self) -> AWSNode:
        properties = PolicyProperties(
            name=self.policy_name,
            displayname=self.policy_name,
            account_id=self.account_id,
            region="global",
            arn=self.arn,
            environmentid=account_node_id(self._environment_account_id),
            policy_name=self.policy_name,
            create_date=self.create_date.isoformat(),
            policy_id=self.policy_id,
            path=self.path,
            default_version_id=self.default_version_id,
            is_aws_managed=self.is_aws_managed,
            is_attachable=self.is_attachable,
            update_date=(self.update_date.isoformat() if self.update_date else None),
            policy_document=json.dumps(self.policy_document),
        )
        node = AWSNode(kinds=[nk.POLICY], properties=properties)
        return node
