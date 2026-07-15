import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field, ValidationError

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
)
from openhound_aws.models.statements import (
    ConditionResult,
    EvaluationContext,
    Statement,
)
from openhound_aws.permissions import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
    merge_condition_evidence,
    permission_edge,
    permission_edge_definitions,
    primitive_edge_candidate,
)

ROLE_MANAGEMENT_PERMISSION_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
    }
)
ROLE_ASSUME_PERMISSION_ACTION = "sts:AssumeRole"
ROLE_PERMISSION_ACTIONS = ROLE_MANAGEMENT_PERMISSION_ACTIONS | {
    ROLE_ASSUME_PERMISSION_ACTION
}


class RoleTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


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
        *permission_edge_definitions("iam:role", ROLE_PERMISSION_ACTIONS),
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


    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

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

    def _parsed_trust_statements(
        self,
    ) -> tuple[tuple[ResourcePolicyStatementRow, Statement], ...]:
        parsed: list[tuple[ResourcePolicyStatementRow, Statement]] = []
        for row in self._lookup.resource_policy_statements(self.arn):
            if row.policy_eval_type != "role_trust":
                continue
            try:
                statement = Statement.model_validate_json(row.statement_json)
            except ValidationError:
                continue
            parsed.append((row, statement))
        return tuple(parsed)

    @staticmethod
    def _unresolved_trust_evidence(
        row: ResourcePolicyStatementRow,
    ) -> str:
        try:
            condition: object = json.loads(row.condition) if row.condition else None
        except json.JSONDecodeError:
            condition = row.condition
        return json.dumps(
            [
                {
                    "evaluation_type": row.policy_eval_type,
                    "evaluation_scope": row.policy_resource_arn,
                    "statement_id": row.statement_id,
                    "condition": condition,
                    "resolution": "unknown",
                    "defaulted": True,
                }
            ]
        )

    def _assume_role_candidate(
        self,
        permission: ProvisionalPermission,
        statements: tuple[tuple[ResourcePolicyStatementRow, Statement], ...],
    ) -> PermissionEdgeCandidate | None:
        context = EvaluationContext.from_principal(
            self._lookup,
            permission.principal_arn,
            self.account_id,
        )
        has_allow = False
        unresolved_evidence: list[str] = []

        for row, statement in statements:
            if not statement.matches_action(ROLE_ASSUME_PERMISSION_ACTION):
                continue
            if not statement.matches_principal(permission.principal_arn):
                continue

            condition_result = statement.evaluate_conditions(context)
            if statement.is_deny:
                if condition_result == ConditionResult.TRUE:
                    return None
                if condition_result == ConditionResult.UNKNOWN:
                    unresolved_evidence.append(
                        self._unresolved_trust_evidence(row)
                    )
                continue

            if not statement.is_allow:
                continue
            if condition_result == ConditionResult.TRUE:
                has_allow = True
            elif condition_result == ConditionResult.UNKNOWN:
                has_allow = True
                unresolved_evidence.append(self._unresolved_trust_evidence(row))

        if not has_allow:
            return None

        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=self.arn,
            resource_type=self.resource_type,
            kind=ek.CAN_ASSUME_ROLE,
            conditions=merge_condition_evidence(
                permission.conditions,
                *unresolved_evidence,
            ),
        )

    @property
    def _management_permission_edges(self) -> Iterator[Edge]:
        for permission in self._lookup.permissions_for_resource(self.arn):
            if permission.action not in ROLE_MANAGEMENT_PERMISSION_ACTIONS:
                continue
            candidate = primitive_edge_candidate(permission)
            if candidate is not None:
                yield permission_edge(candidate)

    @property
    def _assume_role_permission_edges(self) -> Iterator[Edge]:
        permissions = tuple(
            permission
            for permission in self._lookup.permissions_for_resource(self.arn)
            if permission.action == ROLE_ASSUME_PERMISSION_ACTION
        )
        if not permissions:
            return

        statements = self._parsed_trust_statements()
        for permission in permissions:
            candidate = self._assume_role_candidate(permission, statements)
            if candidate is not None:
                yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._aws_principal_trust_edges
        yield from self._federated_provider_edges
        yield from self._management_permission_edges
        yield from self._assume_role_permission_edges
