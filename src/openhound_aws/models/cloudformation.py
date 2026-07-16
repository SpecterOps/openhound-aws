from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.main import app
from openhound_aws.permissions import (
    identity_only_composite_edge_candidates,
    identity_only_edge_candidates,
    permission_edge,
    permission_edge_definitions,
)

CLOUDFORMATION_STACK_PERMISSION_ACTIONS = frozenset(
    {"cloudformation:UpdateStack"}
)
CLOUDFORMATION_CHANGE_SET_ACTIONS = frozenset(
    {
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
    }
)
CLOUDFORMATION_STACK_SET_PERMISSION_ACTIONS = frozenset(
    {"cloudformation:UpdateStackSet"}
)


class CloudFormationStackSetData(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    stack_set_name: str = Field(alias="StackSetName")
    stack_set_id: str | None = Field(alias="StackSetId", default=None)
    stack_set_arn: str = Field(alias="StackSetARN")
    permission_model: str | None = Field(alias="PermissionModel", default=None)
    status: str | None = Field(alias="Status", default=None)
    administration_role_arn: str | None = Field(
        alias="AdministrationRoleARN",
        default=None,
    )
    execution_role_name: str | None = Field(alias="ExecutionRoleName", default=None)


class CloudFormationTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


class CloudFormationStackData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    stack_id: str = Field(alias="StackId")
    stack_name: str = Field(alias="StackName")
    creation_time: datetime | None = Field(alias="CreationTime", default=None)
    last_updated_time: datetime | None = Field(alias="LastUpdatedTime", default=None)
    deletion_time: datetime | None = Field(alias="DeletionTime", default=None)
    role_arn: str | None = Field(alias="RoleARN", default=None)
    stack_status: str | None = Field(alias="StackStatus", default=None)
    capabilities: list[str] | None = Field(alias="Capabilities", default=None)
    tags: list[CloudFormationTags] | None = Field(alias="Tags", default=None)


@dataclass
class CloudFormationStackSetProperties(NodeProperties):
    """Properties for the CloudFormation StackSet node.

    Attributes:
        permission_model: StackSet permission model, such as SELF_MANAGED.
        status: Current StackSet status.
        administration_role_arn: IAM administration role ARN for self-managed StackSets.
        execution_role_name: IAM execution role name used in target accounts.
    """

    permission_model: str | None = None
    status: str | None = None
    administration_role_arn: str | None = None
    execution_role_name: str | None = None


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
    tags: list[str] | None = None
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
        *permission_edge_definitions(
            "cloudformation:stack", CLOUDFORMATION_STACK_PERMISSION_ACTIONS
        ),
        *(
            EdgeDef(
                start=principal_kind,
                end=nk.CLOUDFORMATION_STACK,
                kind=ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
                description=(
                    "AWS principal can create and execute a CloudFormation "
                    "change set"
                ),
            )
            for principal_kind in (nk.USER, nk.ROLE)
        ),
    ],
)
class CloudFormationStack(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "cloudformation"
    resource_type: ClassVar[str] = "cloudformation:stack"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    stack: CloudFormationStackData = Field(alias="Stack")

    @property
    def arn(self) -> str:
        return self.stack.stack_id

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.stack.tags:
            return None

        return [f"{tag.key}={tag.value}" for tag in self.stack.tags]

    @property
    def as_node(self) -> AWSNode:
        properties = CloudFormationStackProperties(
            name=self.stack.stack_name,
            displayname=self.stack.stack_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.stack.stack_id,
            environmentid=account_node_id(self.account_id),
            stack_id=self.stack.stack_id,
            stack_name=self.stack.stack_name,
            stack_status=self.stack.stack_status,
            role_arn=self.stack.role_arn,
            tags=self.tags_flat,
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
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _runs_as_edges(self) -> Iterator[Edge]:
        if self.stack.role_arn:
            yield Edge(
                kind=ek.RUNS_AS,
                start=EdgePath(value=self.as_node.id, match_by="id"),
                end=EdgePath(value=self.stack.role_arn, match_by="id"),
            )

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = self._lookup.permissions_for_resource(self.arn)
        for candidate in identity_only_edge_candidates(
            permissions,
            CLOUDFORMATION_STACK_PERMISSION_ACTIONS,
        ):
            yield permission_edge(candidate)
        for candidate in identity_only_composite_edge_candidates(
            permissions,
            CLOUDFORMATION_CHANGE_SET_ACTIONS,
            ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._runs_as_edges
        yield from self._permission_edges


@app.asset(
    description="AWS CloudFormation StackSet asset, returns a node representing a CloudFormation StackSet.",
    node=NodeDef(
        kind=nk.CLOUDFORMATION_STACK_SET,
        properties=CloudFormationStackSetProperties,
        description="An AWS CloudFormation StackSet that deploys stacks across multiple accounts and regions via an administration/execution role pair",
        icon="layer-group",
        color="#E7157B",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.CLOUDFORMATION_STACK_SET,
            kind=ek.CONTAINS,
            description="AWS account contains CloudFormation StackSet",
        ),
        *permission_edge_definitions(
            "cloudformation:stackset",
            CLOUDFORMATION_STACK_SET_PERMISSION_ACTIONS,
        ),
    ],
)
class CloudFormationStackSet(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "cloudformation"
    resource_type: ClassVar[str] = "cloudformation:stackset"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    stack_set: CloudFormationStackSetData = Field(alias="StackSet")

    @property
    def arn(self) -> str:
        return self.stack_set.stack_set_arn

    @property
    def as_node(self) -> AWSNode:
        properties = CloudFormationStackSetProperties(
            name=f"{self.account_id}:{self.stack_set.stack_set_name}",
            displayname=self.stack_set.stack_set_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.stack_set.stack_set_arn,
            environmentid=account_node_id(self.account_id),
            permission_model=self.stack_set.permission_model,
            status=self.stack_set.status,
            administration_role_arn=self.stack_set.administration_role_arn,
            execution_role_name=self.stack_set.execution_role_name,
        )
        return AWSNode(kinds=[nk.CLOUDFORMATION_STACK_SET], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        for candidate in identity_only_edge_candidates(
            self._lookup.permissions_for_resource(self.arn),
            CLOUDFORMATION_STACK_SET_PERMISSION_ACTIONS,
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._permission_edges


@app.asset(description="AWS CloudFormation stack resource support asset.")
class CloudFormationStackResource(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    stack_id: str = Field(alias="StackId")
    stack_name: str = Field(alias="StackName")
    stack_arn: str = Field(alias="StackArn")
    resource: dict[str, Any] = Field(alias="Resource")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
