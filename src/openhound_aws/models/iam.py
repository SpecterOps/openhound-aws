import json

from openhound.core.asset import BaseAsset
from pydantic import BaseModel, ConfigDict, Field, model_validator

type StringOrList = str | list[str]
type ConditionScalar = str | int | float | bool
type ConditionValue = ConditionScalar | list[ConditionScalar]
type ConditionBlock = dict[str, dict[str, ConditionValue]]
type PrincipalValue = str | list[str]
type PrincipalBlock = str | dict[str, PrincipalValue]


class PermissionsBoundary(BaseModel):
    """IAM permissions boundary (applies to User and Role)"""

    # model_config = ConfigDict(populate_by_name=True)
    permissions_boundary_type: str = Field(alias="PermissionsBoundaryType")
    permissions_boundary_arn: str = Field(alias="PermissionsBoundaryArn")


class ManagedPolicyReference(BaseModel):
    """Reference to an attached IAM managed policy."""

    model_config = ConfigDict(populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_arn: str = Field(alias="PolicyArn")


class GroupReference(BaseModel):
    """Resolved IAM group reference for user membership edges."""

    model_config = ConfigDict(populate_by_name=True)

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")


class ResourcePolicyStatement(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    sid: str | None = Field(alias="Sid", default=None)
    effect: str = Field(alias="Effect")
    principal: PrincipalBlock | None = Field(alias="Principal", default=None)
    not_principal: PrincipalBlock | None = Field(alias="NotPrincipal", default=None)
    action: StringOrList | None = Field(alias="Action", default=None)
    not_action: StringOrList | None = Field(alias="NotAction", default=None)
    resource: StringOrList | None = Field(alias="Resource", default=None)
    not_resource: StringOrList | None = Field(alias="NotResource", default=None)
    condition: ConditionBlock | None = Field(alias="Condition", default=None)


class ResourcePolicy(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    version: str | None = Field(alias="Version", default=None)
    id: str | None = Field(alias="Id", default=None)
    statement: ResourcePolicyStatement | list[ResourcePolicyStatement] = Field(
        alias="Statement"
    )

    @model_validator(mode="before")
    @classmethod
    def parse_json_string(cls, data: object) -> object:
        if isinstance(data, str):
            return json.loads(data)
        return data

    @property
    def statements(self) -> list[ResourcePolicyStatement]:
        if isinstance(self.statement, list):
            return self.statement
        return [self.statement]


class ResourcePolicyResponse(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    policy: ResourcePolicy | None = Field(alias="Policy", default=None)


class ResourcePolicyAsset(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    resource_type: str
    resource_arn: str
    policy: ResourcePolicy = Field(alias="Policy")
