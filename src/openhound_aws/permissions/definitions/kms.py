from openhound_aws.kinds import edges as ek

from .types import PermissionDefinition, PermissionProjection, ResourcePolicyMode

KMS_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "kms:CreateGrant",
        ek.CAN_CREATE_KMS_GRANT,
        frozenset({"kms:key"}),
        derived_edge_kinds=frozenset({ek.CAN_SELF_GRANT_KMS_OPS}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:Decrypt",
        ek.CAN_DECRYPT_KMS_KEY,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:DisableKey",
        ek.CAN_DISABLE_KMS_KEY,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:Encrypt",
        ek.CAN_ENCRYPT_KMS_KEY,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:GenerateDataKey",
        ek.CAN_GENERATE_KMS_DATA_KEY,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:ListKeys", ek.CAN_LIST_KMS_KEYS, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "kms:PutKeyPolicy",
        ek.CAN_MODIFY_KMS_KEY_POLICY,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
    PermissionDefinition(
        "kms:ScheduleKeyDeletion",
        ek.CAN_SCHEDULE_KMS_KEY_DELETION,
        frozenset({"kms:key"}),
        projection=PermissionProjection.KMS,
        accepts_resource_policy=True,
        resource_policy_mode=ResourcePolicyMode.REQUIRE_ALLOW,
    ),
)
