from typing import TYPE_CHECKING

from openhound_aws.permissions.core import (
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


class Permissions:
    def __init__(self, resource_arn: str, lookup: "AWSLookup") -> None:
        self.resource_arn = resource_arn
        self.lookup = lookup
        self._permissions: tuple[ProvisionalPermission, ...] | None = None

    @property
    def permissions(self) -> tuple[ProvisionalPermission, ...]:
        if self._permissions is None:
            self._permissions = self.lookup.permissions_for_resource(self.resource_arn)
        return self._permissions


class ResourcePolicyPermissions(Permissions):
    def __init__(self, resource_arn: str, lookup: "AWSLookup") -> None:
        super().__init__(resource_arn, lookup)
        self._statements: tuple[ResourcePolicyStatementRow, ...] | None = None

    @property
    def statement_resource_arn(self) -> str:
        return self.resource_arn

    @property
    def statements(self) -> tuple[ResourcePolicyStatementRow, ...]:
        if self._statements is None:
            self._statements = tuple(
                row
                if isinstance(row, ResourcePolicyStatementRow)
                else ResourcePolicyStatementRow(*row)
                for row in self.lookup.resource_policy_statements(
                    self.statement_resource_arn
                )
            )
        return self._statements
