from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.iam import (
    AssumeRolePolicyDocument,
    InstanceProfileReference,
    RoleLastUsed,
    evaluate_iam_principal_permissions,
)
from openhound_aws.permission_edges import (
    Permission,
    PermissionEvaluationContext,
    PrincipalPermissionEvaluationContext,
    account_id,
    compose_permission_edges,
    condition_allows_service,
    permission_edge,
)


class RoleTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


@dataclass(frozen=True)
class PassRolePath:
    service: str
    service_principal: str
    required_actions: tuple[str, ...]
    allow_trust_rewrite: bool = False


PASS_ROLE_PATHS = (
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStack",),
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"),
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStack",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStackSet",),
    ),
    PassRolePath("ec2", "ec2.amazonaws.com", ("ec2:RunInstances",)),
    PassRolePath("ec2", "ec2.amazonaws.com", ("ec2:RequestSpotInstances",)),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:AssociateIamInstanceProfile",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:ReplaceIamInstanceProfileAssociation",),
        allow_trust_rewrite=True,
    ),
    PassRolePath("eks", "ec2.amazonaws.com", ("eks:CreateNodegroup",)),
    PassRolePath("lambda", "lambda.amazonaws.com", ("lambda:CreateFunction",)),
    PassRolePath(
        "lambda",
        "lambda.amazonaws.com",
        ("lambda:UpdateFunctionConfiguration",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:CreateAssociation"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:AssociateIamInstanceProfile"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ModifyInstanceAttribute"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ReplaceIamInstanceProfileAssociation"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:SendCommand"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:StartSession"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:StartAutomationExecution"),
        allow_trust_rewrite=True,
    ),
)

ADMIN_ROLE_PASS_PATHS = (
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStack",),
    ),
    PassRolePath("ec2", "ec2.amazonaws.com", ("ec2:RunInstances",)),
    PassRolePath("eks", "ec2.amazonaws.com", ("eks:CreateNodegroup",)),
    PassRolePath("lambda", "lambda.amazonaws.com", ("lambda:CreateFunction",)),
)


@dataclass
class RoleProperties(NodeProperties):
    """Properties for an IAM role node.

    Attributes:
        role_name: Native IAM role name.
        create_date: Timestamp when the role was created.
        role_id: Native IAM role identifier.
        path: IAM path assigned to the role.
        description: Role description.
        assume_role_policy_document: JSON-encoded role trust policy.
        max_session_duration: Maximum role session duration in seconds.
        last_used_date: Timestamp when the role was last used.
        last_used_region: AWS region in which the role was last used.
        tags: IAM tags formatted as `key=value` strings.
        permissions_boundary_arn: ARN of the permissions boundary applied to the role.
    """

    role_name: str
    create_date: str
    role_id: str
    path: str
    description: str | None = None
    assume_role_policy_document: str | None = None
    max_session_duration: int | None = None
    last_used_date: str | None = None
    last_used_region: str | None = None
    tags: list[str] | None = None
    permissions_boundary_arn: str | None = None


@app.asset(
    description="AWS Role asset, returns a node representing an AWS Role.",
    node=NodeDef(
        kind=nk.ROLE,
        properties=RoleProperties,
        description="AWS role",
        icon="id-badge",
        color="#F472B6",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.ROLE,
            kind=ek.CONTAINS,
            description="AWS account contains IAM role",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.USER,
            kind=ek.TRUSTS,
            description="AWS role trusts IAM user",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ROLE,
            kind=ek.TRUSTS,
            description="AWS role trusts IAM role",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ACCOUNT,
            kind=ek.TRUSTS,
            description="AWS role trusts AWS account",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.ROLE,
            kind=ek.TRUSTED_BY,
            description="IAM user is trusted by AWS role",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ROLE,
            kind=ek.TRUSTED_BY,
            description="IAM role is trusted by AWS role",
        ),
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.ROLE,
            kind=ek.TRUSTED_BY,
            description="AWS account is trusted by AWS role",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.SAML_PROVIDER,
            kind=ek.TRUSTS_SAML_PROVIDER,
            description="AWS role trusts SAML identity provider",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.OIDC_PROVIDER,
            kind=ek.TRUSTS_OIDC_PROVIDER,
            description="AWS role trusts OIDC identity provider",
        ),
        EdgeDef(
            start=nk.SAML_PROVIDER,
            end=nk.ROLE,
            kind=ek.CAN_ASSUME_ROLE_WITH_SAML,
            description="SAML identity provider can assume AWS role",
        ),
        EdgeDef(
            start=nk.OIDC_PROVIDER,
            end=nk.ROLE,
            kind=ek.CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
            description="OIDC identity provider can assume AWS role",
        ),
    ],
)
class Role(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "iam"
    resource_type: ClassVar[str] = "iam:role"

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
    tags: list[RoleTags] | None = Field(alias="Tags", default=None)
    instance_profile_list: list[InstanceProfileReference] = Field(
        alias="InstanceProfileList", default_factory=list
    )
    account_id: str | None = Field(alias="AccountId", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None
        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def as_node(self) -> AWSNode:
        properties = RoleProperties(
            name=self.role_name,
            displayname=self.role_name,
            account_id=self.account_id,
            role_name=self.role_name,
            create_date=self.create_date.isoformat(),
            role_id=self.role_id,
            region="global",
            arn=self.arn,
            path=self.path,
            description=self.description,
            assume_role_policy_document=self.assume_role_policy_document.model_dump_json(
                by_alias=True, exclude_none=True
            ),
            max_session_duration=self.max_session_duration,
            last_used_date=(
                self.role_last_used.last_used_date.isoformat()
                if self.role_last_used and self.role_last_used.last_used_date
                else None
            ),
            last_used_region=(
                self.role_last_used.region if self.role_last_used else None
            ),
            tags=self.tags_flat,
            permissions_boundary_arn=self._lookup.permission_boundary(self.arn),
            environmentid=account_node_id(self.account_id),
        )
        node = AWSNode(kinds=[nk.ROLE], properties=properties)
        return node

    @staticmethod
    def evaluate_permissions(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        if context.resource_arn.endswith(":role/*"):
            yield from Role._wildcard_permission_edges(context)
            return

        yield from Role._pretrust_permission_edges(context)
        yield from Role._pass_role_permission_edges(context)

    @staticmethod
    def evaluate_principal_permissions(
        context: PrincipalPermissionEvaluationContext,
    ) -> Iterator[Edge]:
        yield from evaluate_iam_principal_permissions(context)

    @staticmethod
    def _wildcard_permission_edges(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        role_account_id = account_id(context.resource_arn)
        if role_account_id is None:
            return

        # Wildcard ARNs are policy-evaluation targets, not graph resources.
        context.consumed.update(context.permissions_by_kind)
        account_path = EdgePath(
            value=account_node_id(role_account_id), match_by="id"
        )

        wildcard_edges = (
            ("iam:AttachRolePolicy", ek.CAN_ATTACH_ROLE_POLICY_WILDCARD),
            ("iam:PutRolePolicy", ek.CAN_PUT_ROLE_POLICY_WILDCARD),
        )
        for action, edge_kind in wildcard_edges:
            permission = context.permissions_by_action.get(action)
            if permission is None:
                continue
            yield permission_edge(edge_kind, context.start, account_path, permission)

        create_role = context.permissions_by_action.get("iam:CreateRole")
        grant_policy = context.permissions_by_action.get(
            "iam:AttachRolePolicy"
        ) or context.permissions_by_action.get("iam:PutRolePolicy")
        assume_role = context.permissions_by_action.get("sts:AssumeRole")
        if (
            create_role is not None
            and grant_policy is not None
            and assume_role is not None
        ):
            yield permission_edge(
                ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
                context.start,
                account_path,
                (create_role, grant_policy, assume_role),
                composed=True,
                traversable=True,
            )

        pass_role = context.permissions_by_action.get("iam:PassRole")
        if create_role is None or grant_policy is None or pass_role is None:
            return

        service_permissions: list[tuple[PassRolePath, Permission]] = []
        for path in ADMIN_ROLE_PASS_PATHS:
            if not condition_allows_service(
                pass_role.conditions, path.service_principal
            ):
                continue
            service_permission = context.effective_actions.get(
                (role_account_id, path.required_actions[0])
            )
            if service_permission is not None:
                service_permissions.append((path, service_permission))

        if not service_permissions:
            return

        yield permission_edge(
            ek.CAN_CREATE_AND_PASS_ADMIN_ROLE,
            context.start,
            account_path,
            (
                create_role,
                grant_policy,
                pass_role,
                *(permission for _, permission in service_permissions),
            ),
            composed=True,
            traversable=True,
            services=", ".join(
                sorted(path.service for path, _ in service_permissions)
            ),
        )

    @staticmethod
    def _pretrust_permission_edges(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        update_trust = context.permissions_by_kind.get(ek.CAN_UPDATE_ASSUME_ROLE_POLICY)
        assume_conditions = context.pretrust_assume_role_conditions.get(
            context.resource_arn
        )
        if (
            update_trust is None
            or assume_conditions is None
            or context.start_node.properties.arn == context.resource_arn
        ):
            return

        yield permission_edge(
            ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME,
            context.start,
            context.end,
            (
                update_trust,
                Permission(
                    resource_type=context.resource_type,
                    resource_arn=context.resource_arn,
                    action="sts:AssumeRole",
                    edge_kind=None,
                    conditions=assume_conditions,
                ),
            ),
            composed=True,
            traversable=True,
        )

    @staticmethod
    def _pass_role_permission_edges(
        context: PermissionEvaluationContext,
    ) -> Iterator[Edge]:
        pass_role = context.permissions_by_kind.get(ek.CAN_PASS_ROLE_TO_SERVICE)
        if pass_role is None:
            return

        role_account_id = account_id(context.resource_arn)
        trusted_services = set(
            context.lookup.role_trusted_services(context.resource_arn)
        )
        update_trust = context.permissions_by_kind.get(ek.CAN_UPDATE_ASSUME_ROLE_POLICY)
        matched_paths: list[
            tuple[PassRolePath, list[Permission], Permission | None]
        ] = []
        if role_account_id is not None:
            for path in PASS_ROLE_PATHS:
                if not condition_allows_service(
                    pass_role.conditions, path.service_principal
                ):
                    continue
                candidate_permissions = [
                    context.effective_actions.get((role_account_id, action))
                    for action in path.required_actions
                ]
                if any(permission is None for permission in candidate_permissions):
                    continue
                resolved_permissions = [
                    permission
                    for permission in candidate_permissions
                    if permission is not None
                ]

                native_trust = path.service_principal in trusted_services
                trust_update = (
                    update_trust
                    if not native_trust and path.allow_trust_rewrite
                    else None
                )
                if native_trust or trust_update is not None:
                    matched_paths.append(
                        (
                            path,
                            resolved_permissions,
                            trust_update,
                        )
                    )

        if matched_paths and context.start_node.properties.arn != context.resource_arn:
            paths_by_service: dict[
                str, list[tuple[PassRolePath, list[Permission], Permission | None]]
            ] = defaultdict(list)
            for match in matched_paths:
                paths_by_service[match[0].service].append(match)

            selected_paths = [
                min(
                    service_paths,
                    key=lambda match: (
                        match[2] is not None,
                        sum(bool(permission.conditions) for permission in match[1]),
                        len(match[0].required_actions),
                        match[0].required_actions,
                    ),
                )
                for service_paths in paths_by_service.values()
            ]
            native_services = sorted(
                path.service
                for path, _, trust_update in selected_paths
                if trust_update is None
            )
            rewrite_services = sorted(
                path.service
                for path, _, trust_update in selected_paths
                if trust_update is not None
            )
            condition_permissions = [pass_role]
            for _, selected_permissions, trust_update in selected_paths:
                condition_permissions.extend(selected_permissions)
                if trust_update is not None:
                    condition_permissions.append(trust_update)
            yield permission_edge(
                ek.CAN_PASS_ROLE_TO_SERVICE,
                context.start,
                context.end,
                condition_permissions,
                composed=True,
                traversable=True,
                services=", ".join(native_services),
                services_via_trust_rewrite=", ".join(rewrite_services),
                has_trust_rewrite_path=bool(rewrite_services),
            )

        context.consumed.add(ek.CAN_PASS_ROLE_TO_SERVICE)

    @property
    def _resource_edges(self) -> Iterator[Edge]:
        yield from compose_permission_edges(
            self.as_node,
            self._lookup,
        )

    @staticmethod
    def _account_id_from_principal(principal: str) -> str | None:
        if principal.isdigit() and len(principal) == 12:
            return principal
        parts = principal.split(":")
        if len(parts) > 4 and parts[0] == "arn" and parts[2] == "iam":
            return parts[4]
        return None

    @staticmethod
    def _principal_path(principal: str) -> EdgePath | None:
        if principal == "*":
            return None

        account_id = Role._account_id_from_principal(principal)
        if account_id is None:
            return None

        if principal.isdigit() or principal.endswith(":root"):
            return EdgePath(value=account_node_id(account_id), match_by="id")
        if ":user/" in principal:
            return EdgePath(value=principal, match_by="id")
        if ":role/" in principal:
            return EdgePath(value=principal, match_by="id")
        return None

    @property
    def _aws_principal_trust_edges(self) -> Iterator[Edge]:
        role_path = EdgePath(value=self.as_node.id, match_by="id")
        for statement in self.assume_role_policy_document.statements:
            if not statement.is_allow or not statement.allows_action("sts:AssumeRole"):
                continue

            for principal in statement.aws_principals:
                principal_path = self._principal_path(principal)
                if principal_path is None:
                    continue

                principal_account_id = self._account_id_from_principal(principal)
                if principal_account_id == self.account_id:
                    yield Edge(kind=ek.TRUSTS, start=role_path, end=principal_path)
                    yield Edge(kind=ek.TRUSTED_BY, start=principal_path, end=role_path)

    @property
    def _federated_provider_edges(self) -> Iterator[Edge]:
        role_path = EdgePath(value=self.as_node.id, match_by="id")
        for statement in self.assume_role_policy_document.statements:
            if not statement.is_allow:
                continue

            for provider_arn in statement.federated_principals:
                provider_parts = provider_arn.split(":")
                if len(provider_parts) < 6 or provider_parts[0] != "arn":
                    continue

                provider_account_id = provider_parts[4]
                if provider_account_id != self.account_id:
                    continue

                if ":saml-provider/" in provider_arn and statement.allows_action(
                    "sts:AssumeRoleWithSAML"
                ):
                    saml_provider_path = EdgePath(value=provider_arn, match_by="id")
                    yield Edge(
                        kind=ek.TRUSTS_SAML_PROVIDER,
                        start=role_path,
                        end=saml_provider_path,
                    )
                    yield Edge(
                        kind=ek.CAN_ASSUME_ROLE_WITH_SAML,
                        start=saml_provider_path,
                        end=role_path,
                    )
                if ":oidc-provider/" in provider_arn and statement.allows_action(
                    "sts:AssumeRoleWithWebIdentity"
                ):
                    oidc_provider_path = EdgePath(value=provider_arn, match_by="id")
                    yield Edge(
                        kind=ek.TRUSTS_OIDC_PROVIDER,
                        start=role_path,
                        end=oidc_provider_path,
                    )
                    yield Edge(
                        kind=ek.CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
                        start=oidc_provider_path,
                        end=role_path,
                    )

    @property
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)
        yield from self._aws_principal_trust_edges
        yield from self._federated_provider_edges
        yield from self._resource_edges
