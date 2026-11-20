from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import (  # type: ignore[import-untyped]
    BaseAsset,
    EdgeDef,
    NodeDef,
)
from pydantic import BaseModel, ConfigDict, Field, computed_field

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


class AWSResource(BaseModel):
    arn: str
    owning_account_id: str
    resource_type: str
    service: str
    region: str | None = "global"


@dataclass
class ResourceNodeProperties(NodeProperties):
    pass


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
        kind=nk.RESOURCE,
        properties=ResourceNodeProperties,
        description="AWS generic resource node",
        icon="cubes",
        color="#94A3B8",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.RESOURCE,
            kind=ek.CONTAINS,
            description="AWS account contains resource",
        )
    ],
)
class Resource(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    arn: str = Field(alias="Arn")
    owning_account_id: str = Field(alias="OwningAccountId")
    region: str = Field(alias="Region")
    resource_type: str = Field(alias="ResourceType")
    service: str = Field(alias="Service")
    properties: list[ResourceProperties] = Field(alias="Properties")

    @computed_field  # type: ignore[prop-decorator]  # Pydantic supports computed properties.
    @property
    def name(self) -> str:
        return self.arn.split(":")[-1]

    @property
    def edges(self) -> Iterator[Edge]:
        yield from account_contains(self.as_node)

    @property
    def as_node(self) -> AWSNode:
        node_properties = ResourceNodeProperties(
            name=self.name,
            displayname=self.name,
            account_id=self.owning_account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.owning_account_id),
        )

        node = AWSNode(kinds=[nk.RESOURCE], properties=node_properties)
        return node
