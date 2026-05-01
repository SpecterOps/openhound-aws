from collections.abc import Iterator
from pydantic import BaseModel, ConfigDict, computed_field, Field
from openhound_aws.graph import (
    Edge,
    Node,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from dataclasses import dataclass
from datetime import datetime


@dataclass
class ResourceNodeProperties(NodeProperties):
    pass


@dataclass
class ResourceNode(Node):
    properties: ResourceNodeProperties


class PropertiesData(BaseModel):
    key: str = Field(alias="Key")
    value: str = Field(alias="Value")


class ResourceProperties(BaseModel):
    name: str = Field(alias="Name")
    last_reported_at: datetime = Field(alias="LastReportedAt")
    data: list[PropertiesData] = Field(alias="Data")


@app.asset(
    description="AWS generic resource asset, returns a node representing an AWS resource with edges to the owning account and any attached policies.",
    node=NodeDef(
        kind=nk.AWS_RESOURCE,
        properties=ResourceNodeProperties,
        description="AWS generic resource node",
        icon="cubes",
    ),
    edges=[
        EdgeDef(
            start=nk.AWS_ACCOUNT,
            end=nk.AWS_RESOURCE,
            kind=ek.AWS_CONTAINS,
            description="AWS account contains resource",
        )
    ],
)
class Resource(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    arn: str = Field(alias="Arn")
    owning_account_id: str = Field(alias="OwningAccountId")
    region: str = Field(alias="Region")
    resource_type: str = Field(alias="ResourceType")
    service: str = Field(alias="Service")
    properties: list[ResourceProperties] = Field(alias="Properties")

    @computed_field
    @property
    def name(self) -> str:
        return self.arn.split(":")[-1]

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def as_node(self) -> "ResourceNode":
        node_properties = ResourceNodeProperties(
            name=self.name,
            displayname=self.name,
            aws_account_id=self.owning_account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.owning_account_id),
            created_at=None,
        )

        # kind = Node.gen_node_type(self.resource_type)
        node = ResourceNode(kinds=[nk.AWS_RESOURCE], properties=node_properties)
        # node.attach_context(self.owning_account_id)
        return node
