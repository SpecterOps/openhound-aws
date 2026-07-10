from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.main import app


class CloudFormationStackData(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    stack_id: str | None = Field(alias="StackId", default=None)
    stack_name: str = Field(alias="StackName")
    creation_time: datetime | None = Field(alias="CreationTime", default=None)
    last_updated_time: datetime | None = Field(alias="LastUpdatedTime", default=None)
    deletion_time: datetime | None = Field(alias="DeletionTime", default=None)
    role_arn: str | None = Field(alias="RoleARN", default=None)
    stack_status: str | None = Field(alias="StackStatus", default=None)
    capabilities: list[str] | None = Field(alias="Capabilities", default=None)
    tags: list[dict[str, Any]] | None = Field(alias="Tags", default=None)


@dataclass
class CloudFormationStackProperties(NodeProperties):
    """Properties for the CloudFormation stack node.

    Attributes:
        stack_id: Native CloudFormation stack ID.
        stack_name: CloudFormation stack name.
        stack_status: Current stack status.
        role_arn: IAM execution role ARN used by the stack.
        capabilities: CloudFormation capabilities acknowledged for the stack.
        tags: Tags attached to the stack.
        last_updated_time: Last stack update timestamp.
        deletion_time: Stack deletion timestamp, if present.
    """

    stack_id: str | None = None
    stack_name: str | None = None
    stack_status: str | None = None
    role_arn: str | None = None
    capabilities: list[str] | None = None
    tags: list[dict[str, Any]] | None = None
    last_updated_time: str | None = None
    deletion_time: str | None = None


@app.asset(
    description="AWS CloudFormation stack asset, returns a node representing a CloudFormation stack.",
    node=NodeDef(
        kind=nk.CLOUDFORMATION_STACK,
        properties=CloudFormationStackProperties,
        description="AWS CloudFormation stack node",
        icon="layer-group",
        color="#38BDF8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.CLOUDFORMATION_STACK,
            kind=ek.CONTAINS,
            description="AWS account contains CloudFormation stack",
        ),
        EdgeDef(
            start=nk.CLOUDFORMATION_STACK,
            end=nk.ROLE,
            kind=ek.RUNS_AS,
            description="CloudFormation stack executes as IAM role",
        ),
    ],
)
class CloudFormationStack(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    stack: CloudFormationStackData = Field(alias="Stack")

    @property
    def arn(self) -> str:
        return self.stack.stack_id or AWSNode.guid(
            self.stack.stack_name,
            nk.CLOUDFORMATION_STACK,
            self.account_id,
            self.region,
        )

    @property
    def as_node(self) -> AWSNode:
        properties = CloudFormationStackProperties(
            name=self.stack.stack_name,
            displayname=self.stack.stack_name,
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=(
                self.stack.creation_time.isoformat()
                if self.stack.creation_time
                else None
            ),
            stack_id=self.stack.stack_id,
            stack_name=self.stack.stack_name,
            stack_status=self.stack.stack_status,
            role_arn=self.stack.role_arn,
            # capabilities=self.stack.capabilities,
            # tags=self.stack.tags,
            last_updated_time=(
                self.stack.last_updated_time.isoformat()
                if self.stack.last_updated_time
                else None
            ),
            deletion_time=(
                self.stack.deletion_time.isoformat()
                if self.stack.deletion_time
                else None
            ),
        )
        return AWSNode(kinds=[nk.CLOUDFORMATION_STACK], properties=properties)

    @property
    def _contains_edge(self):
        yield account_contains(self.as_node)

    @property
    def _runs_as_edge(self):
        if self.stack.role_arn:
            yield Edge(
                kind=ek.RUNS_AS,
                start=EdgePath(value=self.as_node.id, match_by="id"),
                end=ConditionalEdgePath(
                    kind=nk.ROLE,
                    property_matchers=[
                        PropertyMatch(key="arn", value=self.stack.role_arn)
                    ],
                ),
            )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._runs_as_edge
        yield from self._contains_edge


@app.asset(description="AWS CloudFormation stack resource support asset.")
class CloudFormationStackResource(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    stack_id: str | None = Field(alias="StackId", default=None)
    stack_name: str = Field(alias="StackName")
    stack_arn: str | None = Field(alias="StackArn", default=None)
    resource: dict[str, Any] = Field(alias="Resource")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
