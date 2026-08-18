"""Explicit graph targets for standard finalized permission rows."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from openhound_aws.graph import Edge
from openhound_aws.kinds.mapping import SERVICE_TO_NODE_KIND
from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.edges import finalized_permission_edges


@dataclass(frozen=True, slots=True)
class PermissionTarget:
    """A graph resource that receives standard finalized permission edges."""

    resource_type: str
    receives_standard_permissions: bool = True
    receives_s3_fast_path: bool = False

    def permission_edges(self, rows: Iterable[tuple]) -> Iterator[Edge]:
        """Project this target's standard finalized permission rows."""
        yield from finalized_permission_edges(rows, self.resource_type)


PERMISSION_TARGETS = (
    PermissionTarget("aws:account"),
    PermissionTarget("cloudformation:stack"),
    PermissionTarget("cloudformation:stackset"),
    PermissionTarget("ec2:instance"),
    PermissionTarget("iam:group"),
    PermissionTarget("iam:oidc-provider"),
    PermissionTarget("iam:policy"),
    PermissionTarget("iam:role"),
    PermissionTarget("iam:saml-provider"),
    PermissionTarget("iam:user"),
    PermissionTarget("lambda:function"),
    PermissionTarget(
        "s3:bucket",
        receives_standard_permissions=False,
        receives_s3_fast_path=True,
    ),
    PermissionTarget("ssm:parameter"),
)


PERMISSION_TARGETS_BY_RESOURCE_TYPE = {
    target.resource_type: target for target in PERMISSION_TARGETS
}


def _validate_permission_targets() -> None:
    if len(PERMISSION_TARGETS_BY_RESOURCE_TYPE) != len(PERMISSION_TARGETS):
        raise ValueError("Permission targets must contain unique resource types")

    missing_node_kinds = set(PERMISSION_TARGETS_BY_RESOURCE_TYPE).difference(
        SERVICE_TO_NODE_KIND
    )
    if missing_node_kinds:
        raise ValueError(
            "Permission targets are missing graph node kind mappings: "
            f"{sorted(missing_node_kinds)}"
        )

    defined_standard_targets = {
        resource_type
        for definition in PERMISSION_DEFINITIONS
        if definition.projection == PermissionProjection.STANDARD
        for resource_type in definition.resource_types
    }
    registered_standard_targets = {
        target.resource_type
        for target in PERMISSION_TARGETS
        if target.receives_standard_permissions
    }
    if registered_standard_targets != defined_standard_targets:
        missing = defined_standard_targets - registered_standard_targets
        extra = registered_standard_targets - defined_standard_targets
        raise ValueError(
            "Standard permission target registration is incomplete; "
            f"missing={sorted(missing)}, extra={sorted(extra)}"
        )


_validate_permission_targets()
