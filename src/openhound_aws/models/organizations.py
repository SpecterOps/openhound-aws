from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    NodeProperties,
    account_node_id,
)
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


class OrganizationData(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    organization_id: str = Field(alias="Id")
    arn: str | None = Field(alias="Arn", default=None)
    feature_set: str | None = Field(alias="FeatureSet", default=None)
    master_account_id: str | None = Field(alias="MasterAccountId", default=None)
    management_account_id: str | None = Field(alias="ManagementAccountId", default=None)


@dataclass
class OrganizationProperties(NodeProperties):
    """Properties for the AWS Organizations organization node.

    Attributes:
        organization_id: Native Organizations ID.
        feature_set: Enabled Organizations feature set.
        management_account_id: Management account ID.
    """

    organization_id: str
    feature_set: str | None = None
    management_account_id: str | None = None


@app.asset(
    description="AWS Organizations organization asset.",
    node=NodeDef(
        kind=nk.ORGANIZATION,
        properties=OrganizationProperties,
        description="AWS organization node",
        icon="sitemap",
        color="#F59E0B",
    ),
)
class Organization(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    organization: OrganizationData = Field(alias="Organization")
    scp_policies: list[dict[str, Any]] = Field(alias="SCPPolicies", default_factory=list)
    rcp_policies: list[dict[str, Any]] = Field(alias="RCPPolicies", default_factory=list)
    account_org_paths: dict[str, Any] = Field(
        alias="AccountOrgPaths", default_factory=dict
    )

    @property
    def as_node(self) -> AWSNode:
        management_account_id = (
            self.organization.management_account_id
            or self.organization.master_account_id
        )
        properties = OrganizationProperties(
            name=self.organization.organization_id,
            displayname=self.organization.organization_id,
            aws_account_id=self.account_id,
            aws_region="global",
            arn=self.organization.arn,
            environmentid=account_node_id(self.account_id),
            created_at=None,
            organization_id=self.organization.organization_id,
            feature_set=self.organization.feature_set,
            management_account_id=management_account_id,
        )
        return AWSNode(kinds=[nk.ORGANIZATION], properties=properties)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
