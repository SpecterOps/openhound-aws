import json

import pytest

from openhound_aws.kinds import edges as ek
from openhound_aws.models.kms import KMSKey
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.evidence import (
    EMPTY_CONDITION_EVIDENCE,
    ConditionEvidence,
)
from openhound_aws.permissions.kms_permissions import (
    KMS_PERMISSION_ACTIONS,
    KMSPermissions,
)
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/example"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/caller"


class KMSPermissionLookup:
    def __init__(
        self,
        permissions: tuple[ProvisionalPermission, ...] = (),
        statements: tuple[ResourcePolicyStatementRow, ...] = (),
        constraints: tuple[ConstraintPolicyStatementRow, ...] = (),
        boundary_principals: frozenset[str] = frozenset(),
        organization_constraints: tuple[ConstraintPolicyStatementRow, ...] = (),
        organization_scopes: tuple[str, ...] = (),
    ) -> None:
        self.permissions = permissions
        self.statements = statements
        self.constraints = constraints
        self.boundary_principals = boundary_principals
        self.organization_constraints = organization_constraints
        self.organization_scopes = organization_scopes

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return self.permissions

    def resource_model_permissions_for_resource(
        self,
        resource_arn: str,
        additional_actions: frozenset[str] = frozenset(),
    ) -> tuple[ProvisionalPermission, ...]:
        return tuple(
            permission
            for permission in self.permissions_for_resource(resource_arn)
            if permission.action in KMS_PERMISSION_ACTIONS | additional_actions
        )

    def resource_policy_statements(
        self, resource_arn: str
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        return self.statements

    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[str, str, str, str] | None:
        if principal_arn == USER_ARN:
            return ACCOUNT_ID, "User", "alice", "AIDAALICE"
        if principal_arn == ROLE_ARN:
            return ACCOUNT_ID, "Role", "caller", "AROACALLER"
        return None

    def account_organization(self, account_id: str) -> tuple[str, str, str] | None:
        return None

    def permission_boundary(self, principal_arn: str) -> str | None:
        if principal_arn in self.boundary_principals:
            return f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"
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
            for row in self.organization_constraints
            if row.evaluation_type == policy_eval_type
        )

    def organization_policy_scopes(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[str, ...]:
        return self.organization_scopes


def _key(
    *,
    grants: list[dict] | None = None,
    key_manager: str = "CUSTOMER",
    key_state: str = "Enabled",
) -> KMSKey:
    return KMSKey.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Arn": KEY_ARN,
            "KeyMetadata": {
                "KeyId": "example",
                "Arn": KEY_ARN,
                "KeyManager": key_manager,
                "KeyState": key_state,
            },
            "Grants": grants or [],
        }
    )


def _permission(
    action: str,
    principal_arn: str = USER_ARN,
) -> ProvisionalPermission:
    return ProvisionalPermission(
        principal_arn=principal_arn,
        principal_account_id=ACCOUNT_ID,
        action=action,
        resource_arn=KEY_ARN,
        resource_account_id=ACCOUNT_ID,
        resource_type="kms:key",
        resource_has_policy=True,
    )


def _permission_row(action: str) -> tuple:
    return (
        USER_ARN,
        ACCOUNT_ID,
        action,
        KEY_ARN,
        ACCOUNT_ID,
        "kms:key",
        True,
        "",
    )


def _policy_row(
    statement: dict,
    index: int = 0,
    *,
    policy_version: str | None = None,
) -> ResourcePolicyStatementRow:
    condition = statement.get("Condition")
    return ResourcePolicyStatementRow(
        statement_id=f"kms:{index}",
        policy_eval_type="resource",
        policy_resource_arn=KEY_ARN,
        resource_type="kms:key",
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


def _constraint_row(
    statement: dict,
    *,
    evaluation_type: str = "permissions_boundary",
    evaluation_scope: str = "boundary",
) -> ConstraintPolicyStatementRow:
    condition = statement.get("Condition")
    return ConstraintPolicyStatementRow(
        statement_id=f"{evaluation_type}:0",
        evaluation_type=evaluation_type,
        evaluation_scope=evaluation_scope,
        policy_identifier=evaluation_scope,
        statement_json=json.dumps(statement),
        condition=json.dumps(condition) if condition is not None else None,
    )


def _permission_edges(key: KMSKey) -> list:
    permissions = KMSPermissions(
        key.arn,
        key.account_id,
        key.resource_type,
        key.key_metadata.key_manager,
        key.grants,
        key._lookup,
        key_state=key.key_metadata.key_state,
    )
    return [
        permission_edge(candidate)
        for candidate in permissions.permission_candidates
    ]


def test_identity_permission_requires_matching_key_policy_allow() -> None:
    key = _key()
    key._lookup = KMSPermissionLookup(permissions=(_permission("kms:Decrypt"),))
    assert _permission_edges(key) == []

    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:Decrypt"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(key)] == [ek.CAN_DECRYPT_KMS_KEY]


def test_raw_identity_row_resolves_key_policy_resource_variable() -> None:
    permissions = KMSPermissions(
        KEY_ARN,
        ACCOUNT_ID,
        "kms:key",
        "CUSTOMER",
        [],
        KMSPermissionLookup(),
        permission_rows=(_permission_row("kms:Decrypt"),),
        statement_rows=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "kms:Decrypt",
                    "Resource": (
                        f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:"
                        "key/${aws:username}"
                    ),
                },
                policy_version="2012-10-17",
            ),
        ),
    )

    assert list(permissions.permission_candidates) == []


def test_raw_kms_rows_materialize_only_after_policy_acceptance() -> None:
    statements = (
        _policy_row(
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": "kms:Decrypt",
                "Resource": "*",
            }
        ),
        _policy_row(
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": "s3:GetObject",
                "Resource": "*",
            },
            index=1,
        ),
    )

    class Lookup(KMSPermissionLookup):
        def iter_direct_grant_permissions_for_resource(
            self,
            resource_arn: str,
        ):
            assert resource_arn == KEY_ARN
            return iter(())

    permissions = KMSPermissions(
        KEY_ARN,
        ACCOUNT_ID,
        "kms:key",
        "CUSTOMER",
        [],
        Lookup(statements=statements),
        permission_rows=(
            _permission_row("kms:Decrypt"),
            _permission_row("kms:Encrypt"),
        ),
        statement_rows=statements,
    )

    evaluated = tuple(permissions._evaluate_permissions())

    assert [permission.action for permission in evaluated] == ["kms:Decrypt"]


def test_empty_lookup_evidence_reuses_immutable_singleton() -> None:
    first = ProvisionalPermission.from_lookup_row(
        _permission_row("kms:Decrypt")
    )
    second = ProvisionalPermission.from_lookup_row(
        _permission_row("kms:Encrypt")
    )

    assert first.condition_evidence is EMPTY_CONDITION_EVIDENCE
    assert second.condition_evidence is EMPTY_CONDITION_EVIDENCE


def test_create_grant_emits_primitive_and_kms_self_grant_implication() -> None:
    key = _key()
    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:CreateGrant"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "kms:CreateGrant",
                    "Resource": "*",
                }
            ),
        ),
    )

    edges = _permission_edges(key)

    assert [edge.kind for edge in edges] == [
        ek.CAN_CREATE_KMS_GRANT,
        ek.CAN_SELF_GRANT_KMS_OPS,
    ]
    assert all(edge.properties.composed is False for edge in edges)


def test_exact_same_account_key_policy_grants_direct_permission() -> None:
    key = _key()
    key._lookup = KMSPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                }
            ),
        ),
    )

    edges = _permission_edges(key)

    assert [edge.kind for edge in edges] == [ek.CAN_DECRYPT_KMS_KEY]
    assert edges[0].properties.has_conditions is True
    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    assert evidence.any_of[0].all_of[0].evaluation_type == "resource"


def test_key_policy_deny_blocks_identity_and_direct_permission() -> None:
    statements = (
        _policy_row(
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": "kms:Decrypt",
                "Resource": "*",
            }
        ),
        _policy_row(
            {
                "Effect": "Deny",
                "Principal": {"AWS": USER_ARN},
                "Action": "kms:Decrypt",
                "Resource": "*",
            },
            index=1,
        ),
    )
    key = _key()
    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:Decrypt"),),
        statements=statements,
    )

    assert _permission_edges(key) == []


def test_direct_role_key_policy_grant_requires_boundary_allow() -> None:
    policy = _policy_row(
        {
            "Effect": "Allow",
            "Principal": {"AWS": ROLE_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        }
    )
    key = _key()
    key._lookup = KMSPermissionLookup(
        statements=(policy,),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                }
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )
    assert _permission_edges(key) == []

    key._lookup = KMSPermissionLookup(
        statements=(policy,),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": KEY_ARN,
                }
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )

    assert [edge.kind for edge in _permission_edges(key)] == [ek.CAN_DECRYPT_KMS_KEY]


def test_kms_grant_authorizes_and_preserves_runtime_constraints() -> None:
    key = _key(
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
                "Constraints": {"EncryptionContextEquals": {"application": "example"}},
            }
        ]
    )
    key._lookup = KMSPermissionLookup()

    edges = _permission_edges(key)

    assert [edge.kind for edge in edges] == [ek.CAN_DECRYPT_KMS_KEY]
    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    scope = evidence.any_of[0].all_of[0]
    assert scope.evaluation_type == "kms_grant"
    assert scope.alternatives[0].statement_id == "grant-1"
    assert scope.alternatives[0].resolution == "unknown"


@pytest.mark.parametrize(
    "evaluation_type,boundary_principals",
    [
        ("identity", frozenset()),
        ("permissions_boundary", frozenset({USER_ARN})),
    ],
)
def test_explicit_principal_deny_blocks_kms_grant(
    evaluation_type: str,
    boundary_principals: frozenset[str],
) -> None:
    key = _key(
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
            }
        ]
    )
    key._lookup = KMSPermissionLookup(
        constraints=(
            _constraint_row(
                {
                    "Effect": "Deny",
                    "Action": "kms:Decrypt",
                    "Resource": KEY_ARN,
                },
                evaluation_type=evaluation_type,
            ),
        ),
        boundary_principals=boundary_principals,
    )

    assert _permission_edges(key) == []


def test_key_policy_deny_blocks_kms_grant() -> None:
    key = _key(
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
            }
        ]
    )
    key._lookup = KMSPermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                }
            ),
        ),
    )

    assert _permission_edges(key) == []


def test_organization_deny_blocks_kms_grant() -> None:
    key = _key(
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
            }
        ]
    )
    key._lookup = KMSPermissionLookup(
        organization_constraints=(
            _constraint_row(
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                evaluation_type="scp",
                evaluation_scope="r-root",
            ),
            _constraint_row(
                {
                    "Effect": "Deny",
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                },
                evaluation_type="scp",
                evaluation_scope="r-root",
            ),
        ),
        organization_scopes=("r-root",),
    )

    assert _permission_edges(key) == []


def test_aws_managed_key_omits_direct_capabilities() -> None:
    key = _key(key_manager="AWS")
    key._lookup = KMSPermissionLookup(
        permissions=tuple(
            _permission(action)
            for action in (
                "kms:Decrypt",
                "kms:DisableKey",
                "kms:PutKeyPolicy",
                "kms:ScheduleKeyDeletion",
            )
        ),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                }
            ),
        ),
    )

    assert _permission_edges(key) == []


@pytest.mark.parametrize("key_state", ["PendingDeletion", "PendingReplicaDeletion"])
def test_pending_deletion_key_omits_usable_capabilities(key_state: str) -> None:
    key = _key(key_state=key_state)
    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:Decrypt"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                }
            ),
        ),
    )

    assert _permission_edges(key) == []


def test_overlapping_kms_sources_emit_one_unconditional_edge() -> None:
    key = _key(
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
            }
        ]
    )
    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:Decrypt"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                }
            ),
        ),
    )

    edges = _permission_edges(key)

    assert [edge.kind for edge in edges] == [ek.CAN_DECRYPT_KMS_KEY]
    assert edges[0].properties.has_conditions is False
