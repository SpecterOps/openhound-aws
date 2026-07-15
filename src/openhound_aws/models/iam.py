"""Shared IAM provider reference models."""

from pydantic import BaseModel, ConfigDict, Field


class ManagedPolicyReference(BaseModel):
    """Reference to an IAM managed policy attached to a principal."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_arn: str = Field(alias="PolicyArn")


class GroupReference(BaseModel):
    """Reference to an IAM group returned in IAM provider payloads."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    group_name: str = Field(alias="GroupName")
    group_id: str | None = Field(alias="GroupId", default=None)
    arn: str | None = Field(alias="Arn", default=None)
