import json
from datetime import datetime

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.models.iam import AssumeRolePolicyDocument
from openhound_aws.models.inline_policy import InlinePolicy
from openhound_aws.models.membership import UserGroupMembership
from openhound_aws.models.organizations import Organization
from openhound_aws.models.policy import Policy
from openhound_aws.models.policy_attachments import PolicyAttachment
from openhound_aws.models.role import Role
from openhound_aws.models.user import User
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.role_permissions import RolePermissions
from openhound_aws.permissions.targets import PERMISSION_TARGETS_BY_RESOURCE_TYPE
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/app"
TRUSTED_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/trusted"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
GROUP_ARN = f"arn:aws:iam::{ACCOUNT_ID}:group/admins"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT_ID}:policy/ReadOnly"
SAML_ARN = f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/CorpSSO"
OIDC_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
)
OTHER_ACCOUNT_SAML_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:saml-provider/ExternalSSO"
OTHER_ACCOUNT_ROOT_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"
OTHER_ACCOUNT_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"


class EmptyPermissionLookup:
    def account_exists(self, account_id: str) -> bool:
        return False

    def permission_boundary(self, principal_arn: str) -> str | None:
        return None

    def group(self, account_id: str | None, group_name: str) -> str | None:
        return None

    def principal_policy_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return ()

    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[str | None, str | None, str | None, str | None] | None:
        return None

    def principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return ()

    def organization_constraint_statements(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return ()

    def organization_policy_scopes(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[str, ...]:
        return ()


def _role(assume_role_policy_document: dict | None = None) -> Role:
    role_data = {
        "RoleName": "app",
        "RoleId": "AROAAPP",
        "Arn": ROLE_ARN,
        "Path": "/",
        "CreateDate": datetime(2024, 1, 1),
        "AccountId": ACCOUNT_ID,
    }
    if assume_role_policy_document is not None:
        role_data["AssumeRolePolicyDocument"] = assume_role_policy_document
    role = Role.model_validate(role_data)
    role._lookup = EmptyPermissionLookup()
    return role


def _safe_edges(role: Role) -> list:
    return [edge for edge in role.edges if edge.kind != ek.CONTAINS]


def test_user_model_emits_only_structural_edges() -> None:
    user = User.model_validate(
        {
            "UserName": "alice",
            "UserId": "AIDAALICE",
            "Arn": USER_ARN,
            "Path": "/",
            "CreateDate": datetime(2024, 1, 1),
            "AccountId": ACCOUNT_ID,
            "GroupList": [],
        }
    )
    user._lookup = EmptyPermissionLookup()

    assert [edge.kind for edge in user.edges] == [ek.CONTAINS]


def test_user_group_membership_emits_member_and_inverse_edges() -> None:
    membership = UserGroupMembership.model_validate(
        {
            "UserName": "alice",
            "UserArn": USER_ARN,
            "GroupName": "admins",
            "GroupId": "AGPAADMINS",
            "GroupArn": GROUP_ARN,
            "AccountId": ACCOUNT_ID,
        }
    )

    edges = list(membership.edges)

    assert [edge.kind for edge in edges] == [ek.HAS_MEMBER, ek.MEMBER_OF]
    assert edges[0].start.value == GROUP_ARN
    assert edges[0].end.value == USER_ARN
    assert edges[1].start.value == USER_ARN
    assert edges[1].end.value == GROUP_ARN


def test_policy_attachment_emits_has_policy_and_attached_to_edges() -> None:
    attachment = PolicyAttachment.model_validate(
        {
            "PolicyArn": POLICY_ARN,
            "EntityType": "Role",
            "EntityName": "app",
            "EntityId": "AROAAPP",
            "EntityArn": ROLE_ARN,
            "AccountId": ACCOUNT_ID,
            "PolicyName": "ReadOnly",
        }
    )

    edges = list(attachment.edges)

    assert [edge.kind for edge in edges] == [ek.ATTACHED_TO, ek.HAS_POLICY]
    assert edges[0].start.value == POLICY_ARN
    assert edges[0].end.value == ROLE_ARN
    assert edges[1].start.value == ROLE_ARN
    assert edges[1].end.value == POLICY_ARN


def test_inline_policy_emits_standard_attachment_edges() -> None:
    policy = InlinePolicy.model_validate(
        {
            "EntityType": "Role",
            "EntityName": "app",
            "EntityId": "AROAAPP",
            "EntityArn": ROLE_ARN,
            "PolicyName": "InlineAccess",
            "PolicyDocument": {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": TRUSTED_ROLE_ARN,
                }
            },
            "AccountId": ACCOUNT_ID,
        }
    )

    edges = [edge for edge in policy.edges if edge.kind != ek.CONTAINS]

    assert policy.as_node is None
    assert edges == []


def test_managed_policy_does_not_emit_assumption_declaration_edges() -> None:
    policy = Policy.model_validate(
        {
            "PolicyName": "AssumeRole",
            "PolicyId": "ANPAASSUME",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AssumeRole",
            "Path": "/",
            "DefaultVersionId": "v1",
            "IsAttachable": True,
            "CreateDate": "2024-01-01T00:00:00Z",
            "AccountId": ACCOUNT_ID,
            "IsAWSManaged": False,
            "PolicyDocument": {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": TRUSTED_ROLE_ARN,
                }
            },
        }
    )
    policy._lookup = EmptyPermissionLookup()

    assert [edge.kind for edge in policy.edges] == [ek.CONTAINS]


def test_assume_role_policy_document_has_empty_statement_default() -> None:
    role = _role()

    assert role.assume_role_policy_document.statements == []
    assert _safe_edges(role) == []


def test_assume_role_policy_document_accepts_single_statement_object() -> None:
    document = AssumeRolePolicyDocument.model_validate(
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Principal": {"Federated": SAML_ARN},
                "Action": "sts:AssumeRoleWithSAML",
            },
        }
    )

    assert len(document.statements) == 1
    assert document.statements[0].is_allow is True
    assert document.statements[0].actions == ["sts:AssumeRoleWithSAML"]
    assert document.statements[0].federated_principals == [SAML_ARN]


def test_role_emits_trusts_and_trusted_by_for_same_account_aws_principals() -> None:
    role = _role(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {
                    "AWS": [
                        USER_ARN,
                        TRUSTED_ROLE_ARN,
                        f"arn:aws:iam::{ACCOUNT_ID}:root",
                    ]
                },
                "Action": "sts:AssumeRole",
            }
        }
    )

    edges = _safe_edges(role)

    assert [edge.kind for edge in edges] == [
        ek.TRUSTS,
        ek.TRUSTED_BY,
        ek.TRUSTS,
        ek.TRUSTED_BY,
        ek.TRUSTS,
        ek.TRUSTED_BY,
    ]
    assert [edges[0].end.value, edges[2].end.value, edges[4].end.value] == [
        USER_ARN,
        TRUSTED_ROLE_ARN,
        account_node_id(ACCOUNT_ID),
    ]
    assert [edges[1].start.value, edges[3].start.value, edges[5].start.value] == [
        USER_ARN,
        TRUSTED_ROLE_ARN,
        account_node_id(ACCOUNT_ID),
    ]


def test_role_skips_external_account_trust_when_account_is_not_collected() -> None:
    role = _role(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": OTHER_ACCOUNT_ROOT_ARN},
                "Action": "sts:AssumeRole",
            }
        }
    )

    assert list(role._aws_principal_trust_edges) == []


def test_role_emits_external_account_trust_when_account_is_collected() -> None:
    role = _role(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": OTHER_ACCOUNT_ROOT_ARN},
                "Action": "sts:AssumeRole",
            }
        }
    )

    class CollectedAccountLookup(EmptyPermissionLookup):
        def account_exists(self, account_id: str) -> bool:
            return account_id == OTHER_ACCOUNT_ID

    role._lookup = CollectedAccountLookup()

    edges = list(role._aws_principal_trust_edges)

    assert [edge.kind for edge in edges] == [ek.TRUSTS, ek.TRUSTED_BY]
    assert edges[0].end.value == OTHER_ACCOUNT_ROOT_ARN
    assert edges[1].start.value == OTHER_ACCOUNT_ROOT_ARN


def test_role_emits_cross_account_trust_to_collected_explicit_principal() -> None:
    role = _role(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": OTHER_ACCOUNT_USER_ARN},
                "Action": "sts:AssumeRole",
            }
        }
    )

    class CollectedPrincipalLookup(EmptyPermissionLookup):
        def iam_principal_exists(self, principal_arn: str) -> tuple[bool]:
            return (principal_arn == OTHER_ACCOUNT_USER_ARN,)

    role._lookup = CollectedPrincipalLookup()

    edges = list(role._aws_principal_trust_edges)

    assert [edge.kind for edge in edges] == [ek.TRUSTS, ek.TRUSTED_BY]
    assert edges[0].end.value == OTHER_ACCOUNT_USER_ARN
    assert edges[1].start.value == OTHER_ACCOUNT_USER_ARN


def test_role_aws_principal_trust_edges_skip_non_allow_and_wrong_action() -> None:
    role = _role(
        {
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": TRUSTED_ROLE_ARN},
                    "Action": "sts:TagSession",
                },
            ]
        }
    )

    assert _safe_edges(role) == []


def test_role_emits_trust_edges_for_saml_and_oidc_federated_principals() -> None:
    role = _role(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": SAML_ARN},
                    "Action": "sts:AssumeRoleWithSAML",
                    "Condition": {"StringEquals": {"SAML:aud": "example"}},
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": [OIDC_ARN]},
                    "Action": ["sts:AssumeRoleWithWebIdentity"],
                    "Condition": {
                        "StringEquals": {
                            "oidc.example.com:sub": "system:serviceaccount"
                        }
                    },
                },
            ]
        }
    )

    edges = _safe_edges(role)

    assert [edge.kind for edge in edges] == [
        ek.TRUSTS_SAML_PROVIDER,
        ek.CAN_ASSUME_ROLE_WITH_SAML,
        ek.TRUSTS_OIDC_PROVIDER,
        ek.CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
    ]
    assert [edges[0].end.value, edges[2].end.value] == [SAML_ARN, OIDC_ARN]
    assert [edges[1].start.value, edges[3].start.value] == [SAML_ARN, OIDC_ARN]
    assert edges[1].properties.is_traversable is True
    assert edges[3].properties.is_traversable is True
    assert json.loads(edges[1].properties.trust_policy_conditions) == {
        "StringEquals": {"SAML:aud": "example"}
    }
    assert json.loads(edges[3].properties.trust_policy_conditions) == {
        "StringEquals": {"oidc.example.com:sub": "system:serviceaccount"}
    }
    assert edges[1].properties.has_trust_policy_conditions is True
    assert edges[3].properties.has_trust_policy_conditions is True
    assert edges[1].properties.has_conditions is False
    assert edges[3].properties.has_conditions is False


def test_role_trust_edges_skip_non_allow_wrong_action_and_cross_account() -> None:
    role = _role(
        {
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": {"Federated": SAML_ARN},
                    "Action": "sts:AssumeRoleWithSAML",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": OIDC_ARN},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": OTHER_ACCOUNT_SAML_ARN},
                    "Action": "sts:AssumeRoleWithSAML",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                },
            ]
        }
    )

    assert _safe_edges(role) == []


def _role_trust_row(
    statement: dict,
    *,
    policy_version: str | None = None,
) -> ResourcePolicyStatementRow:
    condition = statement.get("Condition")
    return ResourcePolicyStatementRow(
        statement_id="role-trust:0",
        policy_eval_type="role_trust",
        policy_resource_arn=ROLE_ARN,
        resource_type="iam:role",
        resource_account_id=ACCOUNT_ID,
        statement_json=json.dumps(statement),
        effect=statement["Effect"],
        principal_json=json.dumps(statement.get("Principal")),
        condition=json.dumps(condition) if condition is not None else None,
        has_action="Action" in statement,
        has_not_action="NotAction" in statement,
        has_resource="Resource" in statement,
        has_not_resource="NotResource" in statement,
        policy_version=policy_version,
    )


class RolePermissionLookup(EmptyPermissionLookup):
    def __init__(
        self,
        permissions: tuple[ProvisionalPermission, ...],
        statements: tuple[ResourcePolicyStatementRow, ...] = (),
        constraints: tuple[ConstraintPolicyStatementRow, ...] = (),
        boundary_arn: str | None = None,
        organization_statements: tuple[ConstraintPolicyStatementRow, ...] = (),
        organization_scopes: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.permissions = permissions
        self.statements = statements
        self.constraints = constraints
        self.boundary_arn = boundary_arn
        self.organization_statements = organization_statements
        self.scopes = organization_scopes or {}

    def permission_boundary(self, principal_arn: str) -> str | None:
        return self.boundary_arn

    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[str, str, str | None, str, str, bool]:
        if principal_arn == ROLE_ARN:
            return (
                ACCOUNT_ID,
                "AssumedRole",
                None,
                "AROATARGET",
                '[{"Key":"Team","Value":"engineering"}]',
                False,
            )
        return (
            ACCOUNT_ID,
            "IAMUser",
            "alice",
            "AIDAALICE",
            '[{"Key":"Team","Value":"platform"}]',
            True,
        )

    def principal_resource_tags(self, principal_arn: str) -> str | None:
        if principal_arn == ROLE_ARN:
            return '[{"Key":"Team","Value":"engineering"}]'
        if principal_arn == USER_ARN:
            return '[{"Key":"Team","Value":"platform"}]'
        return None

    def principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return self.constraints

    def organization_constraint_statements(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return tuple(
            row
            for row in self.organization_statements
            if row.evaluation_type == policy_eval_type
        )

    def organization_policy_scopes(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[str, ...]:
        return self.scopes.get(policy_eval_type, ())

    def account_organization(self, account_id: str) -> tuple[str, str] | None:
        return None


def _role_permission(action: str, *, conditions: str = "") -> ProvisionalPermission:
    return ProvisionalPermission(
        principal_arn=USER_ARN,
        principal_account_id=ACCOUNT_ID,
        action=action,
        resource_arn=ROLE_ARN,
        resource_account_id=ACCOUNT_ID,
        resource_type="iam:role",
        resource_has_policy=True,
        condition_evidence=ConditionEvidence.from_json(conditions),
    )


def _constraint_row(
    evaluation_type: str,
    statement: dict,
    scope: str = "policy",
) -> ConstraintPolicyStatementRow:
    condition = statement.get("Condition")
    return ConstraintPolicyStatementRow(
        statement_id=f"{evaluation_type}:0",
        evaluation_type=evaluation_type,
        evaluation_scope=scope,
        policy_identifier=f"{evaluation_type}-policy",
        statement_json=json.dumps(statement),
        condition=json.dumps(condition) if condition is not None else None,
    )


def test_role_emits_management_permission_despite_trust_policy_flags() -> None:
    permission = _role_permission("iam:AttachRolePolicy")
    row = (
        permission.principal_arn,
        permission.principal_account_id,
        permission.action,
        permission.resource_arn,
        permission.resource_account_id,
        permission.resource_type,
        permission.resource_has_policy,
        permission.condition_evidence.to_json(),
    )

    edges = list(
        PERMISSION_TARGETS_BY_RESOURCE_TYPE[Role.resource_type].permission_edges(
            (row,)
        )
    )

    assert [edge.kind for edge in edges] == [ek.CAN_ATTACH_ROLE_POLICY]


def test_role_trust_uses_known_target_resource_tags() -> None:
    lookup = RolePermissionLookup(
        (_role_permission("sts:AssumeRole"),),
        (
            _role_trust_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {
                            "aws:PrincipalTag/Team": "${aws:ResourceTag/Team}"
                        }
                    },
                },
                policy_version="2012-10-17",
            ),
        ),
    )
    evaluator = RolePermissions(
        ROLE_ARN,
        ACCOUNT_ID,
        "iam:role",
        lookup,
        lookup.permissions,
        statement_rows=lookup.statements,
    )

    assert list(evaluator.permission_candidates) == []


def test_organization_contains_collected_account() -> None:
    organization = Organization.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Organization": {
                "Id": "o-example",
                "Arn": f"arn:aws:organizations::{ACCOUNT_ID}:organization/o-example",
                "FeatureSet": "ALL",
                "ManagementAccountId": ACCOUNT_ID,
            },
            "Roots": [],
        }
    )

    edges = list(organization.edges)

    assert len(edges) == 1
    assert edges[0].kind == ek.CONTAINS
    assert edges[0].start.value == organization.as_node.id
    assert edges[0].end.value == account_node_id(ACCOUNT_ID)
