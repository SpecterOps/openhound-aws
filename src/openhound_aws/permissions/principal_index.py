from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from openhound_aws.permissions.definitions.iam import (
    is_unsupported_service_linked_role_action,
)
from openhound_aws.permissions.types import ProvisionalPermission


@dataclass(frozen=True, slots=True)
class PrincipalPermissionIndex:
    """Index one principal's provisional permissions for composition checks."""

    permissions: tuple[ProvisionalPermission, ...]
    by_action: dict[str, tuple[ProvisionalPermission, ...]]
    by_resource: dict[str, tuple[ProvisionalPermission, ...]]
    wildcard_by_action: dict[str, tuple[ProvisionalPermission, ...]]
    wildcard_principal_resources: dict[str, tuple[ProvisionalPermission, ...]]

    @classmethod
    def build(
        cls,
        permissions: tuple[ProvisionalPermission, ...],
    ) -> "PrincipalPermissionIndex":
        """Build the indexes reused by all composition families."""
        supported_permissions = tuple(
            permission
            for permission in permissions
            if not is_unsupported_service_linked_role_action(
                permission.action,
                permission.resource_arn,
            )
        )
        by_action: dict[str, list[ProvisionalPermission]] = defaultdict(list)
        by_resource: dict[str, list[ProvisionalPermission]] = defaultdict(list)
        wildcard_by_action: dict[str, list[ProvisionalPermission]] = defaultdict(list)
        wildcard_principal_resources: dict[str, list[ProvisionalPermission]] = (
            defaultdict(list)
        )

        for permission in supported_permissions:
            by_action[permission.action].append(permission)
            by_resource[permission.resource_arn].append(permission)
            if any(character in permission.resource_arn for character in "*?["):
                wildcard_by_action[permission.action].append(permission)
            if permission.resource_arn.endswith((":role/*", ":user/*")):
                wildcard_principal_resources[permission.resource_arn].append(permission)

        return cls(
            permissions=supported_permissions,
            by_action={key: tuple(values) for key, values in by_action.items()},
            by_resource={key: tuple(values) for key, values in by_resource.items()},
            wildcard_by_action={
                key: tuple(values) for key, values in wildcard_by_action.items()
            },
            wildcard_principal_resources={
                key: tuple(values)
                for key, values in wildcard_principal_resources.items()
            },
        )

    @property
    def account_id(self) -> str | None:
        """Return the account of the indexed principal, when rows exist."""
        return self.permissions[0].principal_account_id if self.permissions else None

    @staticmethod
    def preferred(
        permissions: Iterable[ProvisionalPermission],
    ) -> ProvisionalPermission | None:
        """Prefer an unconditional authorization alternative when available."""
        candidates = tuple(permissions)
        if not candidates:
            return None
        return min(
            candidates,
            key=lambda permission: (
                bool(permission.condition_evidence),
                permission.resource_arn,
            ),
        )
