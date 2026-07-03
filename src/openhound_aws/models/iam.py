from pydantic import BaseModel, ConfigDict, Field


class PermissionsBoundary(BaseModel):
    """IAM permissions boundary (applies to User and Role)"""

    model_config = ConfigDict(populate_by_name=True)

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
