from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.ec2_permissions import EC2InstancePermissionProjector
from openhound_aws.permissions.ssm_permissions import SSMParameterPermissionProjector

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
OTHER_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"
INSTANCE_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-example"
PARAMETER_ARN = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/example"


def _row(
    action: str,
    resource_arn: str,
    resource_type: str,
    *,
    principal_arn: str = USER_ARN,
    principal_account_id: str = ACCOUNT_ID,
) -> tuple:
    return (
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        ACCOUNT_ID,
        resource_type,
        True,
        "",
    )


def test_ec2_projector_applies_state_to_finalized_rows() -> None:
    projector = EC2InstancePermissionProjector(
        has_ebs_root_volume=True,
        permission_rows=(
            _row("ec2:StartInstances", INSTANCE_ARN, "ec2:instance"),
            _row("ssm:StartSession", INSTANCE_ARN, "ec2:instance"),
        ),
        is_ssm_managed=True,
    )

    candidates = tuple(projector.permission_candidates)

    assert {candidate.kind for candidate in candidates} == {
        ek.SSM_CAN_START_SESSION,
    }
    assert next(
        candidate
        for candidate in candidates
        if candidate.kind == ek.SSM_CAN_START_SESSION
    ).traversable


def test_ec2_projector_emits_only_complete_volume_swap_composite() -> None:
    projector = EC2InstancePermissionProjector(
        has_ebs_root_volume=True,
        permission_rows=tuple(
            _row(action, INSTANCE_ARN, "ec2:instance")
            for action in (
                "ec2:AttachVolume",
                "ec2:DetachVolume",
                "ec2:StartInstances",
                "ec2:StopInstances",
            )
        ),
    )

    assert [candidate.kind for candidate in projector.permission_candidates] == [
        ek.EC2_CAN_VOLUME_SWAP
    ]


def test_ec2_projector_rejects_cross_account_state_actions() -> None:
    projector = EC2InstancePermissionProjector(
        has_ebs_root_volume=True,
        permission_rows=(
            _row(
                "ec2:StartInstances",
                INSTANCE_ARN,
                "ec2:instance",
                principal_arn=OTHER_USER_ARN,
                principal_account_id=OTHER_ACCOUNT_ID,
            ),
        ),
    )

    assert tuple(projector.permission_candidates) == ()


def test_ssm_projector_projects_only_same_account_finalized_rows() -> None:
    projector = SSMParameterPermissionProjector(
        ACCOUNT_ID,
        "us-east-1",
        "String",
        None,
        object(),
        permission_rows=(
            _row("ssm:GetParameter", PARAMETER_ARN, "ssm:parameter"),
            _row(
                "ssm:GetParameter",
                PARAMETER_ARN,
                "ssm:parameter",
                principal_arn=OTHER_USER_ARN,
                principal_account_id=OTHER_ACCOUNT_ID,
            ),
        ),
    )

    candidates = tuple(projector.permission_candidates)

    assert [candidate.kind for candidate in candidates] == [ek.CAN_GET_SSM_PARAMETER]
    assert candidates[0].principal_arn == USER_ARN
