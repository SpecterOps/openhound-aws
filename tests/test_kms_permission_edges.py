import pytest
from dlt.common import json

from openhound_aws.kinds import edges as ek
from openhound_aws.models.kms import KMSKey
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.evidence import (
    EMPTY_CONDITION_EVIDENCE,
)
from openhound_aws.permissions.kms_permissions import (
    KMS_GRANTABLE_OPERATIONS,
    KMSPermissionProjector,
)
from openhound_aws.permissions.types import EvaluatedPermission, ProvisionalPermission

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/example"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/caller"


class KMSPermissionLookup:
    def __init__(
        self,
        permissions: tuple[EvaluatedPermission, ...] = (),
    ) -> None:
        self.permissions = permissions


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
) -> EvaluatedPermission:
    return EvaluatedPermission(
        principal_arn=principal_arn,
        principal_account_id=ACCOUNT_ID,
        action=action,
        resource_arn=KEY_ARN,
        resource_account_id=ACCOUNT_ID,
        resource_type="kms:key",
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


def _permission_edges(key: KMSKey) -> list:
    permissions = KMSPermissionProjector(
        key.key_metadata.key_manager,
        permission_rows=key._lookup.permissions,
        key_state=key.key_metadata.key_state,
    )
    return [
        permission_edge(candidate)
        for candidate in permissions.permission_candidates
    ]


def test_native_finalized_identity_permission_is_projected() -> None:
    key = _key()
    key._lookup = KMSPermissionLookup(permissions=(_permission("kms:Decrypt"),))

    assert [edge.kind for edge in _permission_edges(key)] == [ek.CAN_DECRYPT_KMS_KEY]


def test_raw_native_row_is_materialized_without_policy_reevaluation() -> None:
    permissions = KMSPermissionProjector(
        "CUSTOMER",
        permission_rows=(_permission_row("kms:Decrypt"),),
    )

    assert [
        candidate.kind for candidate in permissions.permission_candidates
    ] == [ek.CAN_DECRYPT_KMS_KEY]


def test_raw_kms_rows_filter_unsupported_actions() -> None:
    permissions = KMSPermissionProjector(
        "CUSTOMER",
        permission_rows=(
            _permission_row("kms:Decrypt"),
            _permission_row("s3:GetObject"),
        ),
    )

    evaluated = tuple(permissions._supported_permissions())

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
    )

    edges = _permission_edges(key)

    assert [edge.kind for edge in edges] == [
        ek.CAN_CREATE_KMS_GRANT,
        ek.CAN_SELF_GRANT_KMS_OPS,
    ]
    assert all(edge.properties.composed is False for edge in edges)
    assert edges[0].properties.grantable_operations is None
    assert json.loads(edges[1].properties.grantable_operations) == list(
        KMS_GRANTABLE_OPERATIONS
    )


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
    )

    assert _permission_edges(key) == []


@pytest.mark.parametrize("key_state", ["PendingDeletion", "PendingReplicaDeletion"])
def test_pending_deletion_key_omits_usable_capabilities(key_state: str) -> None:
    key = _key(key_state=key_state)
    key._lookup = KMSPermissionLookup(
        permissions=(_permission("kms:Decrypt"),),
    )

    assert _permission_edges(key) == []
