from collections.abc import Iterable, Iterator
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
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.ssm_permissions import (
    SSM_PARAMETER_PERMISSION_ACTIONS,
    SSMParameterPermissions,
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
        ),
        *permission_edge_definitions(
            "ssm:parameter",
            SSM_PARAMETER_PERMISSION_ACTIONS,
        ),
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
            name=f"{self.account_id}:{self.parameter.name}",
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
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project finalized permissions targeting an SSM parameter."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = SSMParameterPermissions(
            self.arn,
            self.account_id,
            self.resource_type,
            self.region,
            self.parameter.parameter_type,
            self.parameter.key_id,
            self._lookup,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        account_dispatch = getattr(
            self._lookup,
            "account_permission_dispatch_available",
            None,
        )
        if not callable(account_dispatch) or not account_dispatch():
            yield from self._permission_edges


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
