from collections.abc import Iterator
from dataclasses import replace
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.core import (
    PermissionEdgeCandidate,
    identity_only_composite_edge_candidates,
    identity_only_edge_candidates,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


EC2_INSTANCE_PERMISSION_ACTIONS = frozenset(
    {
        "ec2:AssociateIamInstanceProfile",
        "ec2:CreateImage",
        "ec2:CreateSnapshot",
        "ec2:DisassociateIamInstanceProfile",
        "ec2:GetPasswordData",
        "ec2:ModifyInstanceAttribute",
        "ec2:ReplaceIamInstanceProfileAssociation",
        "ec2:TerminateInstances",
    }
)
EC2_VOLUME_SWAP_ACTIONS = frozenset(
    {
        "ec2:AttachVolume",
        "ec2:DetachVolume",
        "ec2:StartInstances",
        "ec2:StopInstances",
    }
)
SSM_MANAGED_INSTANCE_ACTIONS = frozenset({"ssm:SendCommand", "ssm:StartSession"})


class EC2InstancePermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        region: str,
        instance_id: str,
        has_ebs_root_volume: bool,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.region = region
        self.instance_id = instance_id
        self.has_ebs_root_volume = has_ebs_root_volume

    def _identity_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from identity_only_edge_candidates(
            self.permissions,
            EC2_INSTANCE_PERMISSION_ACTIONS,
        )

    def _ssm_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        candidates = tuple(
            identity_only_edge_candidates(
                self.permissions,
                SSM_MANAGED_INSTANCE_ACTIONS,
            )
        )
        if not candidates or not self.lookup.is_ssm_managed_instance(
            self.resource_account_id,
            self.region,
            self.instance_id,
        ):
            return
        for candidate in candidates:
            yield replace(candidate, traversable=True)

    def _volume_swap_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        if not self.has_ebs_root_volume:
            return
        yield from identity_only_composite_edge_candidates(
            self.permissions,
            EC2_VOLUME_SWAP_ACTIONS,
            ek.EC2_CAN_VOLUME_SWAP,
        )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._identity_candidates()
        yield from self._ssm_candidates()
        yield from self._volume_swap_candidates()
