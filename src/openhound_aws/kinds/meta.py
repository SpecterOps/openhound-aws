from ..permissions.types import MetaEdgeDefinition
from . import edges as ek

S3_OBJECT_ALL = MetaEdgeDefinition(
    kind=ek.S3_OBJECT_ALL,
    resource_type="s3:object",
    constituents=frozenset(
        {
            ek.CAN_GET_OBJECT,
            ek.CAN_GET_OBJECT_ACL,
            ek.CAN_PUT_OBJECT,
            ek.CAN_DELETE_OBJECT,
            ek.CAN_PUT_OBJECT_ACL,
        }
    ),
)

S3_OBJECT_WRITE = MetaEdgeDefinition(
    kind=ek.S3_OBJECT_WRITE,
    resource_type="s3:object",
    constituents=frozenset(
        {
            ek.CAN_GET_OBJECT,
            ek.CAN_GET_OBJECT_ACL,
            ek.CAN_PUT_OBJECT,
        }
    ),
    priority=1,
)

S3_OBJECT_READ = MetaEdgeDefinition(
    kind=ek.S3_OBJECT_READ,
    resource_type="s3:object",
    constituents=frozenset(
        {
            ek.CAN_GET_OBJECT,
            ek.CAN_GET_OBJECT_ACL,
        }
    ),
    priority=2,
)


S3_BUCKET_READ = MetaEdgeDefinition(
    kind=ek.S3_BUCKET_READ,
    resource_type="s3:bucket",
    constituents=frozenset(
        {
            ek.CAN_LIST_BUCKET,
            ek.CAN_GET_BUCKET_ACL,
            ek.CAN_GET_BUCKET_POLICY,
        }
    ),
    priority=2,
)

S3_BUCKET_ALL = MetaEdgeDefinition(
    kind=ek.S3_BUCKET_ALL,
    resource_type="s3:bucket",
    constituents=frozenset(
        {
            ek.CAN_LIST_BUCKET,
            ek.CAN_GET_BUCKET_ACL,
            ek.CAN_GET_BUCKET_POLICY,
            ek.CAN_PUT_OBJECT,
            ek.CAN_DELETE_BUCKET,
            ek.CAN_DELETE_BUCKET_POLICY,
            ek.CAN_PUT_BUCKET_ACL,
            ek.CAN_PUT_BUCKET_POLICY,
            ek.CAN_PUT_BUCKET_PUBLIC_ACCESS_BLOCK,
            ek.CAN_PUT_BUCKET_OWNERSHIP_CONTROLS,
        }
    ),
    traversable=True,
)

S3_BUCKET_WRITE = MetaEdgeDefinition(
    kind=ek.S3_BUCKET_WRITE,
    resource_type="s3:bucket",
    constituents=frozenset(
        {
            ek.CAN_LIST_BUCKET,
            ek.CAN_GET_BUCKET_ACL,
            ek.CAN_GET_BUCKET_POLICY,
            ek.CAN_PUT_OBJECT,
        }
    ),
    priority=1,
)


LAMBDA_ALL = MetaEdgeDefinition(
    kind=ek.LAMBDA_FUNCTION_ALL,
    resource_type="lambda:function",
    constituents=frozenset(
        {
            ek.CAN_INVOKE_LAMBDA_FUNCTION,
            ek.CAN_UPDATE_LAMBDA_CODE,
            ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
            ek.CAN_UPDATE_LAMBDA_URL_CONFIG,
            ek.CAN_ADD_LAMBDA_PERMISSION,
            ek.CAN_REMOVE_LAMBDA_PERMISSION,
            ek.CAN_CREATE_LAMBDA_EVENT_SOURCE,
            ek.CAN_DELETE_LAMBDA_FUNCTION,
        }
    ),
    traversable=True,
)


LAMBDA_WRITE = MetaEdgeDefinition(
    kind=ek.LAMBDA_FUNCTION_WRITE,
    resource_type="lambda:function",
    constituents=frozenset(
        {
            ek.CAN_INVOKE_LAMBDA_FUNCTION,
            ek.CAN_UPDATE_LAMBDA_CODE,
            ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
        }
    ),
    traversable=True,
    priority=1,
)


KMS_KEY_ALL = MetaEdgeDefinition(
    kind=ek.KMS_KEY_ALL,
    resource_type="kms:key",
    constituents=frozenset(
        {
            ek.CAN_DECRYPT_KMS_KEY,
            ek.CAN_ENCRYPT_KMS_KEY,
            ek.CAN_GENERATE_KMS_DATA_KEY,
            ek.CAN_CREATE_KMS_GRANT,
            ek.CAN_SELF_GRANT_KMS_OPS,
            ek.CAN_MODIFY_KMS_KEY_POLICY,
            ek.CAN_DISABLE_KMS_KEY,
            ek.CAN_SCHEDULE_KMS_KEY_DELETION,
        }
    ),
)


KMS_KEY_READ = MetaEdgeDefinition(
    kind=ek.KMS_KEY_READ,
    resource_type="kms:key",
    constituents=frozenset(
        {
            ek.CAN_DECRYPT_KMS_KEY,
            ek.CAN_ENCRYPT_KMS_KEY,
            ek.CAN_GENERATE_KMS_DATA_KEY,
        }
    ),
    priority=1,
)


EC2_VOLUME_SWAP = MetaEdgeDefinition(
    kind=ek.EC2_CAN_VOLUME_SWAP,
    resource_type="ec2:instance",
    constituents=frozenset(
        {
            ek.CAN_ATTACH_VOLUME,
            ek.CAN_DETACH_VOLUME,
            ek.CAN_START_INSTANCE,
            ek.CAN_STOP_INSTANCE,
        }
    ),
    traversable=True,
    retain_incomplete=False,
)


CLOUDFORMATION_EXECUTE_CHANGE_SET = MetaEdgeDefinition(
    kind=ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
    resource_type="cloudformation:stack",
    constituents=frozenset(
        {
            ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET,
            ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET,
        }
    ),
    traversable=True,
    retain_incomplete=False,
)


META_EDGE_DEFINITIONS = (
    S3_OBJECT_ALL,
    S3_OBJECT_WRITE,
    S3_OBJECT_READ,
    S3_BUCKET_ALL,
    S3_BUCKET_WRITE,
    S3_BUCKET_READ,
    LAMBDA_ALL,
    LAMBDA_WRITE,
    KMS_KEY_ALL,
    KMS_KEY_READ,
    EC2_VOLUME_SWAP,
    CLOUDFORMATION_EXECUTE_CHANGE_SET,
)
