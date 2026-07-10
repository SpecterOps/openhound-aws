from pydantic import BaseModel, ConfigDict, Field


class ManagedPolicyReference(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_arn: str = Field(alias="PolicyArn")
