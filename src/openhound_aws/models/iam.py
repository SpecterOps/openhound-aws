import fnmatch
import json
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from openhound_aws.graph import (
    Edge,
    EdgePath,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permission_edges import (
    Permission,
    PrincipalPermissionEvaluationContext,
    account_id,
    permission_edge,
)

type StringOrList = str | list[str]
type ConditionScalar = str | int | float | bool
type ConditionValue = ConditionScalar | list[ConditionScalar]
type ConditionBlock = dict[str, dict[str, ConditionValue]]
type PrincipalValue = str | list[str]
type PrincipalBlock = str | dict[str, PrincipalValue]

SELF_POLICY_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:PutRolePolicy",
        "iam:PutUserPolicy",
    }
)
ROLE_CONTROL_ACTIONS = frozenset({"sts:AssumeRole"})
USER_CONTROL_ACTIONS = frozenset(
    {
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
    }
)
ROLE_REPERMISSION_ACTIONS = frozenset({"iam:AttachRolePolicy", "iam:PutRolePolicy"})
USER_REPERMISSION_ACTIONS = frozenset({"iam:AttachUserPolicy", "iam:PutUserPolicy"})


def _principal_kind(principal_arn: str) -> str | None:
    if principal_arn.endswith("/*"):
        return None
    if ":role/" in principal_arn:
        return nk.ROLE
    if ":user/" in principal_arn:
        return nk.USER
    return None


def evaluate_iam_principal_permissions(
    context: PrincipalPermissionEvaluationContext,
) -> Iterator[Edge]:
    principal_arn = context.start_node.properties.arn
    if principal_arn is None:
        return

    principal_account_id = account_id(principal_arn)
    if principal_account_id is None:
        return

    account_path = EdgePath(
        value=account_node_id(principal_account_id), match_by="id"
    )

    sts_capabilities = (
        (
            "sts:GetFederationToken",
            "sts:federated-user",
            ek.CAN_GET_FEDERATION_TOKEN,
            context.start_node.kinds[0] == nk.USER,
        ),
        (
            "sts:GetSessionToken",
            "sts:session-token",
            ek.CAN_GET_SESSION_TOKEN,
            True,
        ),
    )
    for action, resource_type, edge_kind, supported_principal in sts_capabilities:
        matching_permissions = [
            permission
            for permission in context.permissions
            if permission.action == action and permission.resource_type == resource_type
        ]
        if not matching_permissions:
            continue

        context.consumed.add(edge_kind)
        if not supported_principal:
            continue

        permission = min(
            matching_permissions,
            key=lambda candidate: bool(candidate.conditions),
        )
        yield permission_edge(edge_kind, context.start, context.start, permission)

    provider_escalations = (
        (
            "iam:CreateOpenIDConnectProvider",
            ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE,
        ),
        (
            "iam:CreateSAMLProvider",
            ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE,
        ),
    )
    update_role_trust = [
        permission
        for permission in context.permissions
        if permission.action == "iam:UpdateAssumeRolePolicy"
        and permission.resource_arn != principal_arn
        and account_id(permission.resource_arn) == principal_account_id
        and _principal_kind(permission.resource_arn) == nk.ROLE
    ]
    for create_action, edge_kind in provider_escalations:
        create_provider = next(
            (
                permission
                for permission in context.permissions
                if permission.action == create_action
                and permission.resource_type == "aws:account"
                and account_id(permission.resource_arn) == principal_account_id
            ),
            None,
        )
        if create_provider is None:
            continue

        for update_trust in update_role_trust:
            yield permission_edge(
                edge_kind,
                context.start,
                EdgePath(value=update_trust.resource_arn, match_by="id"),
                (create_provider, update_trust),
                composed=True,
                traversable=True,
            )

    create_policy_versions = [
        permission
        for permission in context.permissions
        if permission.action == "iam:CreatePolicyVersion"
    ]

    if context.lookup.permission_boundary(principal_arn) is None:
        self_permissions = [
            permission
            for permission in context.permissions
            if permission.resource_arn == principal_arn
            and permission.action in SELF_POLICY_ACTIONS
        ]
        self_permissions.extend(
            permission
            for permission in create_policy_versions
            if principal_arn
            in context.lookup.managed_policy_principals(permission.resource_arn)
        )
        if self_permissions:
            yield permission_edge(
                ek.CAN_UPDATE_SELF_POLICY,
                context.start,
                account_path,
                self_permissions,
                composed=True,
                traversable=True,
            )

    control: dict[str, list[Permission]] = defaultdict(list)
    repermission: dict[str, list[Permission]] = defaultdict(list)
    for permission in context.permissions:
        target_arn = permission.resource_arn
        if (
            target_arn == principal_arn
            or account_id(target_arn) != principal_account_id
        ):
            continue

        target_kind = _principal_kind(target_arn)
        if target_kind == nk.ROLE:
            if permission.action in ROLE_CONTROL_ACTIONS:
                control[target_arn].append(permission)
            if permission.action in ROLE_REPERMISSION_ACTIONS:
                repermission[target_arn].append(permission)
        elif target_kind == nk.USER:
            if permission.action in USER_CONTROL_ACTIONS:
                control[target_arn].append(permission)
            if permission.action in USER_REPERMISSION_ACTIONS:
                repermission[target_arn].append(permission)

    for permission in create_policy_versions:
        for target_arn in context.lookup.managed_policy_principals(
            permission.resource_arn
        ):
            if (
                target_arn != principal_arn
                and account_id(target_arn) == principal_account_id
            ):
                repermission[target_arn].append(permission)

    qualifying_permissions: list[Permission] = []
    for target_arn in control.keys() & repermission.keys():
        if context.lookup.permission_boundary(target_arn) is not None:
            continue
        qualifying_permissions.extend(control[target_arn])
        qualifying_permissions.extend(repermission[target_arn])

    if qualifying_permissions:
        yield permission_edge(
            ek.CAN_UPDATE_OTHER_POLICY,
            context.start,
            account_path,
            qualifying_permissions,
            composed=True,
            traversable=True,
        )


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
