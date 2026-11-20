from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from dlt.common import json
from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.collection import ReadStatus


class OrganizationPolicyTarget(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    target_id: str = Field(alias="TargetId")
    type: str = Field(alias="Type")


@dataclass
class ServiceControlPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations service control policy.

    Attributes:
        policy_id: AWS Organizations policy ID.
        policy_name: AWS Organizations policy name.
        policy_description: AWS Organizations policy description.
        content: Raw SCP policy document content.
        aws_managed: Whether this is an AWS-managed Organizations policy.
        policy_type: AWS Organizations policy type.
    """

    policy_id: str
    policy_name: str
    policy_description: str | None = None
    content: str | None = None
    aws_managed: bool = False
    policy_type: str | None = None


@dataclass
class ResourceControlPolicyProperties(NodeProperties):
    """Properties for an AWS Organizations resource control policy.

    Attributes:
        policy_id: AWS Organizations policy ID.
        policy_name: AWS Organizations policy name.
        policy_description: AWS Organizations policy description.
        content: Raw RCP policy document content.
        aws_managed: Whether this is an AWS-managed Organizations policy.
        policy_type: AWS Organizations policy type.
    """

    policy_id: str
    policy_name: str
    policy_description: str | None = None
    content: str | None = None
    aws_managed: bool = False
    policy_type: str | None = None


def _account_policy_edges(
    policy_node: AWSNode,
    account_rows: list[tuple[str]] | list[str],
    edge_kind: str,
) -> Iterator[Edge]:
    policy_path = EdgePath(value=policy_node.id, match_by="id")

    for account_row in account_rows:
        account_id = account_row[0] if isinstance(account_row, tuple) else account_row
        if account_node_id(account_id) == policy_node.id:
            continue
        yield Edge(
            kind=edge_kind,
            start=EdgePath(value=account_node_id(account_id), match_by="id"),
            end=policy_path,
        )


@app.asset(
    description="AWS Organizations service control policy asset.",
    node=NodeDef(
        kind=nk.SERVICE_CONTROL_POLICY,
        properties=ServiceControlPolicyProperties,
        description="AWS service control policy node",
        icon="shield",
        color="#FF5722",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SERVICE_CONTROL_POLICY,
            kind=ek.HAS_SCP,
            description="AWS account has a direct or inherited service control policy",
        )
    ],
)
class ServiceControlPolicy(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    description: str | None = Field(alias="Description", default=None)
    content: dict | None = Field(alias="Content", default=None)
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    type: str = Field(alias="Type")
    targets: list[OrganizationPolicyTarget] = Field(
        alias="Targets", default_factory=list
    )

    @property
    def as_node(self) -> AWSNode:
        properties = ServiceControlPolicyProperties(
            **self.read_status_properties,
            name=self.name,
            displayname=self.name,
            account_id=self.account_id,
            region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            policy_id=self.id,
            policy_name=self.name,
            policy_description=self.description,
            content=(json.dumps(self.content) if self.content is not None else None),
            aws_managed=self.aws_managed,
            policy_type=self.type,
        )
        return AWSNode(kinds=[nk.SERVICE_CONTROL_POLICY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        account_ids = self._lookup.organization_policy_accounts("scp", self.id)
        yield from _account_policy_edges(self.as_node, account_ids, ek.HAS_SCP)


@app.asset(
    description="AWS Organizations resource control policy asset.",
    node=NodeDef(
        kind=nk.RESOURCE_CONTROL_POLICY,
        properties=ResourceControlPolicyProperties,
        description="AWS resource control policy node",
        icon="shield-check",
        color="#0284C7",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.RESOURCE_CONTROL_POLICY,
            kind=ek.HAS_RCP,
            description="AWS account has a direct or inherited resource control policy",
        )
    ],
)
class ResourceControlPolicy(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    name: str = Field(alias="Name")
    description: str | None = Field(alias="Description", default=None)
    content: dict | None = Field(alias="Content", default=None)
    aws_managed: bool = Field(alias="AwsManaged", default=False)
    type: str = Field(alias="Type")
    targets: list[OrganizationPolicyTarget] = Field(
        alias="Targets", default_factory=list
    )

    @property
    def as_node(self) -> AWSNode:
        properties = ResourceControlPolicyProperties(
            **self.read_status_properties,
            name=self.name,
            displayname=self.name,
            account_id=self.account_id,
            region="global",
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            policy_id=self.id,
            policy_name=self.name,
            policy_description=self.description,
            content=(
                json.dumps(self.content, sort_keys=True)
                if self.content is not None
                else None
            ),
            aws_managed=self.aws_managed,
            policy_type=self.type,
        )
        return AWSNode(kinds=[nk.RESOURCE_CONTROL_POLICY], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        account_ids = self._lookup.organization_policy_accounts("rcp", self.id)
        yield from _account_policy_edges(self.as_node, account_ids, ek.HAS_RCP)
