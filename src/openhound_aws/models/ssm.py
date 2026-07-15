from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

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
from openhound_aws.permission_edges import (
    PermissionEvaluationContext,
    condition_allows_context,
    permission_edge,
)


class SSMParameterMetadata(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(alias="Name")
    arn: str | None = Field(alias="ARN", default=None)
    parameter_type: str | None = Field(alias="Type", default=None)
    tier: str | None = Field(alias="Tier", default=None)
    version: int | None = Field(alias="Version", default=None)
    last_modified_date: datetime | None = Field(alias="LastModifiedDate", default=None)
    description: str | None = Field(alias="Description", default=None)
    data_type: str | None = Field(alias="DataType", default=None)
    key_id: str | None = Field(alias="KeyId", default=None)


class SSMParameterTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


class SSMManagedInstanceInformation(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    instance_id: str = Field(alias="InstanceId")
    platform_type: str | None = Field(alias="PlatformType", default=None)
    ping_status: str | None = Field(alias="PingStatus", default=None)


@dataclass
class SSMParameterProperties(NodeProperties):
    """Properties for the SSM parameter node.

    Attributes:
        type: Parameter type metadata only, such as String or SecureString.
        tier: Parameter tier.
        version: Parameter metadata version.
        last_modified: Last modified timestamp.
        description: Parameter description.
        data_type: Parameter data type metadata.
        tags: SSM parameter tags formatted as `key=value` strings.
    """

    type: str | None = None
    tier: str | None = None
    version: int | None = None
    last_modified: str | None = None
    description: str | None = None
    data_type: str | None = None
    tags: list[str] | None = None


@app.asset(
    description="AWS SSM parameter asset, returns a node representing SSM Parameter Store metadata without parameter values.",
    node=NodeDef(
        kind=nk.SSM_PARAMETER,
        properties=SSMParameterProperties,
        description="AWS SSM parameter node",
        icon="sliders",
        color="#38BDF8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.SSM_PARAMETER,
            kind=ek.CONTAINS,
            description="AWS account contains SSM parameter",
        )
    ],
)
class SSMParameter(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "ssm"
    resource_type: ClassVar[str] = "ssm:parameter"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    parameter: SSMParameterMetadata = Field(alias="Parameter")
    tags: list[SSMParameterTags] = Field(alias="Tags", default_factory=list)

    @staticmethod
    def evaluate_permissions(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        encryption = context.lookup.ssm_parameter_encryption(context.resource_arn)
        if encryption is None:
            return

        parameter_type, key_id, key_arn, key_manager = encryption
        if parameter_type != "SecureString" or not key_id:
            return
        if key_manager == "AWS" or key_id == "alias/aws/ssm" or key_id.endswith(
            ":alias/aws/ssm"
        ):
            return

        region = context.resource_arn.split(":", 4)[3]
        condition_context = {
            "kms:viaservice": f"ssm.{region}.amazonaws.com",
        }
        if context.start_node.properties.account_id:
            condition_context["kms:calleraccount"] = (
                context.start_node.properties.account_id
            )

        required_actions = {
            "ssm:GetParameter": "kms:Decrypt",
            "ssm:PutParameter": "kms:Encrypt",
        }
        for ssm_action, kms_action in required_actions.items():
            permission = context.permissions_by_action.get(ssm_action)
            if permission is None or permission.edge_kind is None:
                continue

            kms_permission = (
                context.effective_permissions.get((key_arn, kms_action))
                if key_arn
                else None
            )
            context.consumed.add(permission.edge_kind)
            if kms_permission is None or not condition_allows_context(
                kms_permission.conditions,
                condition_context,
            ):
                continue

            yield permission_edge(
                permission.edge_kind,
                context.start,
                context.end,
                (permission, kms_permission),
                composed=True,
            )

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def arn(self) -> str:
        if self.parameter.arn:
            return self.parameter.arn
        parameter_path = (
            self.parameter.name
            if self.parameter.name.startswith("/")
            else f"/{self.parameter.name}"
        )
        return f"arn:aws:ssm:{self.region}:{self.account_id}:parameter{parameter_path}"

    @property
    def as_node(self) -> AWSNode:
        properties = SSMParameterProperties(
            name=self.parameter.name,
            displayname=self.parameter.name,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            type=self.parameter.parameter_type,
            tier=self.parameter.tier,
            version=self.parameter.version,
            last_modified=(
                self.parameter.last_modified_date.isoformat()
                if self.parameter.last_modified_date
                else None
            ),
            description=self.parameter.description,
            data_type=self.parameter.data_type,
            tags=self.tags_flat,
        )
        return AWSNode(kinds=[nk.SSM_PARAMETER], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)


@app.asset(
    description="AWS SSM managed instance metadata asset, collected as support data for future SSM relationship edges.",
)
class SSMManagedInstance(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    instance_information: SSMManagedInstanceInformation = Field(
        alias="InstanceInformation"
    )

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
