from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from pydantic import BaseModel, ConfigDict, Field, JsonValue

from .iam import (
    AssumeRolePolicyDocument,
    InstanceProfileReference,
    ManagedPolicyReference,
    PermissionsBoundary,
    RoleLastUsed,
)

PolicyDocument = dict[str, JsonValue]


class AADTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


class AADInlinePolicy(BaseModel):
    # model_config = ConfigDict(populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_document: PolicyDocument = Field(
        alias="PolicyDocument", default_factory=dict
    )


class AADPolicyVersion(BaseModel):
    # model_config = ConfigDict(populate_by_name=True)

    version_id: str = Field(alias="VersionId")
    is_default_version: bool = Field(alias="IsDefaultVersion", default=False)
    document: PolicyDocument | None = Field(alias="Document", default=None)


class AADPolicy(BaseModel):
    # model_config = ConfigDict(populate_by_name=True)

    policy_name: str = Field(alias="PolicyName")
    policy_id: str = Field(alias="PolicyId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    default_version_id: str = Field(alias="DefaultVersionId")
    is_attachable: bool | None = Field(alias="IsAttachable", default=None)
    create_date: datetime = Field(alias="CreateDate")
    update_date: datetime | None = Field(alias="UpdateDate", default=None)
    policy_document: PolicyDocument | None = Field(alias="PolicyDocument", default=None)
    policy_version_list: list[AADPolicyVersion] = Field(
        alias="PolicyVersionList", default_factory=list
    )


class AADUser(BaseModel):
    # model_config = ConfigDict(populate_by_name=True)

    user_name: str = Field(alias="UserName")
    user_id: str = Field(alias="UserId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    password_last_used: datetime | None = Field(alias="PasswordLastUsed", default=None)
    group_list: list[str] = Field(alias="GroupList", default_factory=list)
    attached_managed_policies: list[ManagedPolicyReference] = Field(
        alias="AttachedManagedPolicies", default_factory=list
    )
    user_policy_list: list[AADInlinePolicy] = Field(
        alias="UserPolicyList", default_factory=list
    )
    permissions_boundary: PermissionsBoundary | None = Field(
        alias="PermissionsBoundary",
        default=None,
    )
    tags: list[AADTags] | None = Field(alias="Tags", default=None)


class AADGroup(BaseModel):
    # model_config = ConfigDict(populate_by_name=True)

    group_name: str = Field(alias="GroupName")
    group_id: str = Field(alias="GroupId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    attached_managed_policies: list[ManagedPolicyReference] = Field(
        alias="AttachedManagedPolicies", default_factory=list
    )
    group_policy_list: list[AADInlinePolicy] = Field(
        alias="GroupPolicyList", default_factory=list
    )


class AADRole(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    role_name: str = Field(alias="RoleName")
    role_id: str = Field(alias="RoleId")
    arn: str = Field(alias="Arn")
    path: str = Field(alias="Path")
    create_date: datetime = Field(alias="CreateDate")
    assume_role_policy_document: AssumeRolePolicyDocument = Field(
        alias="AssumeRolePolicyDocument", default_factory=AssumeRolePolicyDocument
    )
    description: str | None = Field(alias="Description", default=None)
    max_session_duration: int | None = Field(alias="MaxSessionDuration", default=None)
    role_last_used: RoleLastUsed | None = Field(alias="RoleLastUsed", default=None)
    tags: list[AADTags] | None = Field(alias="Tags", default=None)
    attached_managed_policies: list[ManagedPolicyReference] = Field(
        alias="AttachedManagedPolicies", default_factory=list
    )
    role_policy_list: list[AADInlinePolicy] = Field(
        alias="RolePolicyList", default_factory=list
    )
    permissions_boundary: PermissionsBoundary | None = Field(
        alias="PermissionsBoundary",
        default=None,
    )
    instance_profile_list: list[InstanceProfileReference] = Field(
        alias="InstanceProfileList", default_factory=list
    )


class AccountAuthorizationDetails(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    user_detail_list: list[AADUser] = Field(
        alias="UserDetailList", default_factory=list
    )
    group_detail_list: list[AADGroup] = Field(
        alias="GroupDetailList", default_factory=list
    )
    role_detail_list: list[AADRole] = Field(
        alias="RoleDetailList", default_factory=list
    )
    policies: list[AADPolicy] = Field(alias="Policies", default_factory=list)
