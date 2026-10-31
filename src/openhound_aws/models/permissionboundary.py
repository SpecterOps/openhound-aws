from pydantic import BaseModel, Field


class PrincipalPermissionsBoundary(BaseModel):
    principal_type: str = Field(alias="PrincipalType")
    principal_name: str = Field(alias="PrincipalName")
    principal_arn: str = Field(alias="PrincipalArn")
    boundary_policy_arn: str = Field(alias="BoundaryPolicyArn")
    boundary_policy_type: str = Field(alias="BoundaryPolicyType")
    account_id: str = Field(alias="AccountId")
