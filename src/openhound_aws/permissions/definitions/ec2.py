from openhound_aws.kinds import edges as ek

from .types import PermissionDefinition, PermissionProjection

EC2_PERMISSION_DEFINITIONS = (
    PermissionDefinition(
        "ec2:AssociateIamInstanceProfile",
        ek.CAN_ASSOCIATE_IAM_INSTANCE_PROFILE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:AttachVolume",
        ek.CAN_ATTACH_VOLUME,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
    PermissionDefinition(
        "ec2:CreateImage", ek.CAN_CREATE_IMAGE, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:CreateSnapshot", ek.CAN_CREATE_SNAPSHOT, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:DetachVolume",
        ek.CAN_DETACH_VOLUME,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
    PermissionDefinition(
        "ec2:DisassociateIamInstanceProfile",
        ek.CAN_DISASSOCIATE_IAM_INSTANCE_PROFILE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:GetPasswordData", ek.CAN_GET_PASSWORD_DATA, frozenset({"ec2:instance"})
    ),
    PermissionDefinition(
        "ec2:ModifyInstanceAttribute",
        ek.CAN_MODIFY_EC2_INSTANCE_ATTRIBUTE,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:ReplaceIamInstanceProfileAssociation",
        ek.CAN_REPLACE_IAM_INSTANCE_PROFILE_ASSOCIATION,
        frozenset({"ec2:instance"}),
    ),
    PermissionDefinition(
        "ec2:RequestSpotInstances",
        ek.CAN_REQUEST_SPOT_INSTANCES,
        frozenset({"aws:account"}),
    ),
    PermissionDefinition(
        "ec2:RunInstances", ek.CAN_RUN_INSTANCES, frozenset({"aws:account"})
    ),
    PermissionDefinition(
        "ec2:StartInstances",
        ek.CAN_START_INSTANCE,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
    PermissionDefinition(
        "ec2:StopInstances",
        ek.CAN_STOP_INSTANCE,
        frozenset({"ec2:instance"}),
        projection=PermissionProjection.EC2,
    ),
    PermissionDefinition(
        "ec2:TerminateInstances",
        ek.CAN_TERMINATE_INSTANCES,
        frozenset({"ec2:instance"}),
    ),
)
