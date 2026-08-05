from collections.abc import Iterable, Iterator

from openhound.core.asset import EdgeDef

from openhound_aws.graph import Edge, EdgePath, PermissionEdgeProperties
from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.mapping import SERVICE_TO_NODE_KIND
from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.base import PermissionProjector
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.definitions.iam import (
    is_synthetic_iam_principal_target,
    is_unsupported_service_linked_role_action,
)
from openhound_aws.permissions.evidence import require_condition_evidence
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)


def permission_edge(candidate: PermissionEdgeCandidate) -> Edge:
    """Project an authorized candidate into an OpenGraph edge."""

    trust_conditions, conditions = (
        candidate.condition_evidence.partition_evaluation_type("role_trust")
    )

    return Edge(
        kind=candidate.kind,
        start=EdgePath(value=candidate.principal_arn, match_by="id"),
        end=EdgePath(value=candidate.resource_arn, match_by="id"),
        properties=PermissionEdgeProperties(
            composed=candidate.composed,
            is_traversable=candidate.traversable,
            conditions=conditions.to_json(),
            has_conditions=bool(conditions),
            trust_policy_conditions=trust_conditions.to_json(),
            has_trust_policy_conditions=bool(trust_conditions),
            allow_sources=", ".join(candidate.allow_sources),
            services=candidate.services,
            services_via_trust_rewrite=candidate.services_via_trust_rewrite,
            has_trust_rewrite_path=candidate.has_trust_rewrite_path,
        ),
    )


def finalized_permission_edges(
    rows: Iterable[tuple],
    resource_type: str,
) -> Iterator[Edge]:
    """Project finalized lookup rows for one target model without reevaluation."""

    def supported_permissions() -> Iterator[EvaluatedPermission]:
        for row in rows:
            permission = EvaluatedPermission.from_identity_final_lookup_row(row)
            if permission.resource_type != resource_type:
                raise ValueError(
                    f"Permission for '{permission.resource_type}' was dispatched to "
                    f"'{resource_type}'"
                )
            if resource_type in {
                "iam:role",
                "iam:user",
            } and is_synthetic_iam_principal_target(permission.resource_arn):
                continue
            if is_unsupported_service_linked_role_action(
                permission.action,
                permission.resource_arn,
            ):
                continue
            yield permission

    for candidate in PermissionProjector().project(supported_permissions()):
        if candidate.resource_type != resource_type:
            raise ValueError(
                f"Permission for '{candidate.resource_type}' was dispatched to "
                f"'{resource_type}'"
            )
        yield permission_edge(candidate)


def composite_permission_candidate(
    principal_arn: str,
    resource_arn: str,
    resource_type: str,
    kind: str,
    evidence: Iterable[ProvisionalPermission],
    *,
    traversable: bool = True,
    services: str = "",
    services_via_trust_rewrite: str = "",
    has_trust_rewrite_path: bool = False,
) -> PermissionEdgeCandidate:
    """Build a cross-action candidate from its effective AWS permissions."""
    permissions = tuple(evidence)
    return PermissionEdgeCandidate(
        principal_arn=principal_arn,
        resource_arn=resource_arn,
        resource_type=resource_type,
        kind=kind,
        condition_evidence=require_condition_evidence(
            permission.condition_evidence for permission in permissions
        ),
        composed=True,
        traversable=traversable,
        services=services,
        services_via_trust_rewrite=services_via_trust_rewrite,
        has_trust_rewrite_path=has_trust_rewrite_path,
    )


def permission_edge_definitions(
    resource_type: str,
    actions: Iterable[str],
) -> tuple[EdgeDef, ...]:
    """Declare user and role permission edges emitted by a resource model."""

    end_kind = SERVICE_TO_NODE_KIND[resource_type]
    edge_kinds = {
        ACTION_TO_EDGE_KIND[action]
        for action in actions
        if action in ACTION_TO_EDGE_KIND
    }
    meta_kinds = {
        definition.kind
        for definition in META_EDGE_DEFINITIONS
        if definition.resource_type == resource_type
        and definition.constituents.issubset(edge_kinds)
    }
    edge_kinds.update(meta_kinds)
    return tuple(
        EdgeDef(
            start=principal_kind,
            end=end_kind,
            kind=edge_kind,
            description=f"AWS principal has {edge_kind} permission",
        )
        for edge_kind in edge_kinds
        for principal_kind in (nk.USER, nk.ROLE)
    )
