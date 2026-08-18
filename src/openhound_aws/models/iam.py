import fnmatch
from datetime import datetime

from dlt.common import json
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


class RoleLastUsed(BaseModel):
    """Last-used metadata returned for an IAM role."""

    model_config = ConfigDict(populate_by_name=True)

    last_used_date: datetime | None = Field(alias="LastUsedDate", default=None)
    region: str | None = Field(alias="Region", default=None)


class ManagedPolicyReference(BaseModel):
    """Reference to an attached IAM managed policy."""

    model_config = ConfigDict(populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_arn: str = Field(alias="PolicyArn")


class InstanceProfileReference(BaseModel):
    """IAM instance profile associated with a role."""

    model_config = ConfigDict(populate_by_name=True)

    arn: str = Field(alias="Arn")


class GroupReference(BaseModel):
    """Resolved IAM group reference for user membership edges."""

    model_config = ConfigDict(populate_by_name=True)

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")


class AssumeRolePolicyStatement(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    sid: str | None = Field(alias="Sid", default=None)
    effect: str | None = Field(alias="Effect", default=None)
    principal: PrincipalBlock | None = Field(alias="Principal", default=None)
    not_principal: PrincipalBlock | None = Field(alias="NotPrincipal", default=None)
    action: StringOrList | None = Field(alias="Action", default=None)
    not_action: StringOrList | None = Field(alias="NotAction", default=None)
    condition: ConditionBlock | None = Field(alias="Condition", default=None)

    @staticmethod
    def _as_list(value: StringOrList | None) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value]
        return [str(value)]

    @staticmethod
    def _principal_values(
        principal: PrincipalBlock | None, principal_type: str
    ) -> list[str]:
        if not isinstance(principal, dict):
            return []
        value = principal.get(principal_type)
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value]
        return [str(value)]

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"

    @property
    def actions(self) -> list[str]:
        return self._as_list(self.action)

    @property
    def federated_principals(self) -> list[str]:
        return self._principal_values(self.principal, "Federated")

    @property
    def aws_principals(self) -> list[str]:
        return self._principal_values(self.principal, "AWS")

    def allows_action(self, action: str) -> bool:
        return any(
            fnmatch.fnmatch(action.lower(), statement_action.lower())
            for statement_action in self.actions
        )


class AssumeRolePolicyDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    version: str | None = Field(alias="Version", default=None)
    statement: AssumeRolePolicyStatement | list[AssumeRolePolicyStatement] = Field(
        alias="Statement", default_factory=list
    )

    @model_validator(mode="before")
    @classmethod
    def parse_json_string(cls, data: object) -> object:
        if data is None:
            return {}
        if isinstance(data, str):
            return json.loads(data)
        return data

    @property
    def statements(self) -> list[AssumeRolePolicyStatement]:
        if isinstance(self.statement, list):
            return self.statement
        return [self.statement]


class ResourcePolicyStatement(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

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
    model_config = ConfigDict(populate_by_name=True)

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
    model_config = ConfigDict(populate_by_name=True)
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)


class ResourcePolicyAsset(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    resource_type: str
    resource_arn: str
    policy: ResourcePolicy = Field(alias="Policy")
