from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import EvaluatedPermission, ProvisionalPermission

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


ROLE_ASSUME_PERMISSION_ACTION = "sts:AssumeRole"
ROLE_PERMISSION_ACTIONS = actions_for_resource_type("iam:role") - {
    "iam:CreateRole",
    "iam:PassRole",
}
ROLE_MANAGEMENT_PERMISSION_ACTIONS = ROLE_PERMISSION_ACTIONS - {
    ROLE_ASSUME_PERMISSION_ACTION
}


class RolePermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | ProvisionalPermission] = (),
    ) -> None:
        """Initialize projection from native-finalized role permissions."""
        super().__init__(
            resource_arn,
            lookup,
            permission_rows=permission_rows,
        )

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-finalized role assumptions."""
        for permission in self.permissions:
            if permission.action != ROLE_ASSUME_PERMISSION_ACTION:
                continue
            yield EvaluatedPermission.from_provisional(permission)
