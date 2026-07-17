from collections.abc import Iterator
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


CLOUDFORMATION_STACK_PERMISSION_ACTIONS = frozenset({"cloudformation:UpdateStack"})
CLOUDFORMATION_CHANGE_SET_ACTIONS = frozenset(
    {
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
    }
)


class CloudFormationStackPermissions(Permissions):
    def __init__(self, resource_arn: str, lookup: "AWSLookup") -> None:
        super().__init__(resource_arn, lookup)

    def _identity_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from identity_only_edge_candidates(
            self.permissions,
            CLOUDFORMATION_STACK_PERMISSION_ACTIONS,
        )

    def _change_set_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from identity_only_composite_edge_candidates(
            self.permissions,
            CLOUDFORMATION_CHANGE_SET_ACTIONS,
            ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
        )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._identity_candidates()
        yield from self._change_set_candidates()
