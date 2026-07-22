from openhound_aws.kinds import edges as ek

from .types import ActionTargetDefinition, PermissionDefinition


S3_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "s3:DeleteBucket", ek.CAN_DELETE_BUCKET, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:DeleteBucketPolicy", ek.CAN_DELETE_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:DeleteObject", ek.CAN_DELETE_OBJECT, frozenset({"s3:object"})
    ),
    PermissionDefinition(
        "s3:GetBucketAcl", ek.CAN_GET_BUCKET_ACL, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:GetBucketPolicy", ek.CAN_GET_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition("s3:GetObject", ek.CAN_GET_OBJECT, frozenset({"s3:object"})),
    PermissionDefinition(
        "s3:GetObjectAcl", ek.CAN_GET_OBJECT_ACL, frozenset({"s3:object"})
    ),
    PermissionDefinition(
        "s3:ListAllMyBuckets", ek.CAN_LIST_ALL_MY_BUCKETS, frozenset({"aws:account"})
    ),
    PermissionDefinition("s3:ListBucket", ek.CAN_LIST_BUCKET, frozenset({"s3:bucket"})),
    PermissionDefinition(
        "s3:PutAccountPublicAccessBlock",
        ek.CAN_PUT_ACCOUNT_PUBLIC_ACCESS_BLOCK,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "s3:PutBucketAcl", ek.CAN_PUT_BUCKET_ACL, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:PutBucketOwnershipControls",
        ek.CAN_PUT_BUCKET_OWNERSHIP_CONTROLS,
        frozenset({"s3:bucket"}),
    ),
    PermissionDefinition(
        "s3:PutBucketPolicy", ek.CAN_PUT_BUCKET_POLICY, frozenset({"s3:bucket"})
    ),
    PermissionDefinition(
        "s3:PutBucketPublicAccessBlock",
        ek.CAN_PUT_BUCKET_PUBLIC_ACCESS_BLOCK,
        frozenset({"s3:bucket"}),
    ),
    PermissionDefinition(
        "s3:PutObject",
        ek.CAN_PUT_OBJECT,
        frozenset({"s3:object"}),
        target=ActionTargetDefinition(
            mode="parent",
            parent_resource_type="s3:bucket",
            resource_suffix="/*",
        ),
    ),
    PermissionDefinition(
        "s3:PutObjectAcl", ek.CAN_PUT_OBJECT_ACL, frozenset({"s3:object"})
    ),
)
