from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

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


class OrganizationData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    organization_id: str = Field(alias="Id")
    arn: str = Field(alias="Arn")
    feature_set: str | None = Field(alias="FeatureSet", default=None)
    master_account_id: str | None = Field(alias="MasterAccountId", default=None)
    management_account_id: str | None = Field(alias="ManagementAccountId", default=None)


class OrganizationRelationship(ReadStatus):
    """Immediate parent-child relationship in an AWS organization."""

    model_config = ConfigDict(populate_by_name=True)

    organization_id: str = Field(alias="OrganizationId")
    parent_id: str = Field(alias="ParentId")
    parent_type: str = Field(alias="ParentType")
    child_id: str = Field(alias="ChildId")
    child_type: str = Field(alias="ChildType")
    child_name: str | None = Field(alias="ChildName", default=None)


@dataclass
class OrganizationProperties(NodeProperties):
    """Properties for the AWS Organizations organization node.

    Attributes:
        org_id: Native Organizations ID.
        feature_set: Enabled Organizations feature set.
        master_account_id: Management account ID.
    """

    org_id: str
    feature_set: str | None = None
    master_account_id: str | None = None


@app.asset(
    description="AWS Organizations organization asset.",
    node=NodeDef(
        kind=nk.ORGANIZATION,
        properties=OrganizationProperties,
        description="AWS organization node",
        icon="sitemap",
        color="#F59E0B",
    ),
    edges=[
        EdgeDef(
            start=nk.ORGANIZATION,
            end=nk.ACCOUNT,
            kind=ek.CONTAINS,
            description="AWS organization contains collected AWS account",
        )
    ],
)
class Organization(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    organization: OrganizationData = Field(alias="Organization")
    roots: list[dict[str, Any]] = Field(alias="Roots", default_factory=list)

    @property
    def as_node(self) -> AWSNode:
        management_account_id = (
            self.organization.management_account_id
            or self.organization.master_account_id
        )
        properties = OrganizationProperties(
            **self.read_status_properties,
            name=self.organization.organization_id,
            displayname=self.organization.organization_id,
            account_id=self.account_id,
            region="global",
            arn=self.organization.arn,
            environmentid=account_node_id(self.account_id),
            org_id=self.organization.organization_id,
            feature_set=self.organization.feature_set,
            master_account_id=management_account_id,
        )
        return AWSNode(kinds=[nk.ORGANIZATION], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        if self.as_node.id == account_node_id(self.account_id):
            return

        yield Edge(
            kind=ek.CONTAINS,
            start=EdgePath(value=self.as_node.id, match_by="id"),
            end=EdgePath(value=account_node_id(self.account_id), match_by="id"),
        )
