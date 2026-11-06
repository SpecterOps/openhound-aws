from collections.abc import Collection, Iterable, Iterator
from dataclasses import replace
from functools import cached_property
from typing import TYPE_CHECKING

from dlt.common import json

from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.evidence import require_condition_evidence
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    MetaEdgeDefinition,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


# Meta definitions are static, so group them once instead of repeatedly scanning the
# registry for every principal/resource pair. A lower numeric priority runs first;
# definitions with the same priority form one wave and inspect the same candidate set.
META_EDGE_WAVES_BY_RESOURCE_TYPE = {
    resource_type: tuple(
        tuple(
            definition
            for definition in META_EDGE_DEFINITIONS
            if definition.resource_type == resource_type
            and definition.priority == priority
        )
        for priority in sorted(
            {
                definition.priority
                for definition in META_EDGE_DEFINITIONS
                if definition.resource_type == resource_type
            }
        )
    )
    for resource_type in {
        definition.resource_type for definition in META_EDGE_DEFINITIONS
    }
}


class PermissionProjector:
    """Project finalized AWS permission facts into primitive and meta candidates."""

    def _primitive_candidate(
        self,
        permission: EvaluatedPermission,
    ) -> PermissionEdgeCandidate | None:
        """Map one effective AWS action to its BloodHound edge definition."""

        # Self-management remains authorization evidence, never a graph hop.
        if permission.principal_arn == permission.resource_arn:
            return None
        kind = ACTION_TO_EDGE_KIND.get(permission.action)
        if kind is None:
            return None

        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=permission.resource_arn,
            resource_type=permission.resource_type,
            kind=kind,
            condition_evidence=permission.condition_evidence,
            allow_sources=permission.allow_sources,
            composed=permission.composed,
            traversable=permission.traversable,
        )

    def _edge_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project accepted permissions to primitive or service-semantic edges."""
        for permission in permissions:
            # Check if the permission has a valid edge defined in our mapping
            # returns a valid PermissionEdgeCandidate if so
            candidate = self._primitive_candidate(permission)
            if candidate is not None:
                yield candidate

    def _meta_candidate(
        self,
        definition: MetaEdgeDefinition,
        candidates: dict[str, PermissionEdgeCandidate],
    ) -> PermissionEdgeCandidate | None:
        """Build one BloodHound meta edge from its effective constituents."""
        if not candidates:
            return None

        example = next(iter(candidates.values()))
        if definition.resource_type != example.resource_type:
            return None
        if not definition.constituents.issubset(candidates):
            return None

        constituents = [
            candidates[kind] for kind in sorted(definition.constituents)
        ]
        return PermissionEdgeCandidate(
            principal_arn=example.principal_arn,
            resource_arn=example.resource_arn,
            resource_type=example.resource_type,
            kind=definition.kind,
            condition_evidence=require_condition_evidence(
                candidate.condition_evidence for candidate in constituents
            ),
            allow_sources=tuple(
                dict.fromkeys(
                    source
                    for candidate in constituents
                    for source in candidate.allow_sources
                )
            ),
            composed=True,
            traversable=definition.traversable,
            composite_components=json.dumps(
                [
                    {
                        "kind": candidate.kind,
                        "source_arn": candidate.principal_arn,
                        "target_arn": candidate.resource_arn,
                        "granting_policy_sources": list(candidate.allow_sources),
                        "conditions": json.loads(
                            candidate.condition_evidence.to_json() or "[]"
                        ),
                    }
                    for candidate in constituents
                ]
            ),
        )

    def _consolidate_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> dict[tuple[str, str, str], dict[str, PermissionEdgeCandidate]]:
        """Merge alternative AWS authorization sources for the same permission."""
        consolidated: dict[
            tuple[str, str, str], dict[str, PermissionEdgeCandidate]
        ] = {}

        # For each candidate (ie. permission + edge kind)
        for candidate in candidates:
            # Group by principal_arn, resource_arn, resource_type
            endpoint = (
                candidate.principal_arn,
                candidate.resource_arn,
                candidate.resource_type,
            )

            # Create an additional lookup with the Edge kind as it's key
            candidates_by_kind = consolidated.setdefault(endpoint, {})

            existing = candidates_by_kind.get(candidate.kind)
            if existing is None:
                candidates_by_kind[candidate.kind] = candidate
                continue

            candidates_by_kind[candidate.kind] = replace(
                existing,
                condition_evidence=existing.condition_evidence.alternative(
                    candidate.condition_evidence
                ),
                allow_sources=tuple(
                    dict.fromkeys((*existing.allow_sources, *candidate.allow_sources))
                ),
                composed=existing.composed and candidate.composed,
                traversable=existing.traversable or candidate.traversable,
            )

        # Now return the consolidated list of permissions, where
        # each group (principal, resource, type) contains the permissions where
        # the edge kind is it's key
        return consolidated

    def _finalize_candidates(
        self, candidates: Iterable[PermissionEdgeCandidate]
    ) -> Iterator[PermissionEdgeCandidate]:
        """Replace complete constituent bundles with prioritized meta edges."""

        candidates_by_endpoint = self._consolidate_candidates(candidates)

        for candidates_by_kind in candidates_by_endpoint.values():
            # Each endpoint pair is finalized independently. `remaining` is reduced
            # after each wave so a lower-priority meta cannot reuse constituents that
            # were already consumed by a higher-priority meta.
            remaining = dict(candidates_by_kind)
            meta_candidates: list[PermissionEdgeCandidate] = []
            resource_type = next(iter(remaining.values())).resource_type
            waves = META_EDGE_WAVES_BY_RESOURCE_TYPE.get(
                resource_type,
                (),
            )
            for wave in waves:
                # Defer removal until every definition in this wave has inspected the
                # same input. This mirrors AWSHound's wave-level suppression behavior.
                suppressed: set[str] = set()
                for definition in wave:
                    candidate = self._meta_candidate(definition, remaining)
                    if candidate is not None:
                        meta_candidates.append(candidate)
                    # True meta edges retain partial constituent bundles. Action
                    # composites set retain_incomplete=False because their constituent
                    # edges are internal prerequisites and must never reach the graph.
                    if (
                        candidate is not None
                        or not definition.retain_incomplete
                    ):
                        suppressed.update(definition.constituents)
                for kind in suppressed:
                    remaining.pop(kind, None)

            yield from meta_candidates
            yield from remaining.values()

    def project(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project finalized permissions without performing authorization evaluation."""

        # Yields the same permissions but enriched with the mapped BloodHound edge
        edge_candidates = self._edge_candidates(permissions)

        # Finalize the edges by adding optional meta edges, ie. a combination of permissions resulting
        # in a "grouped" edge.
        yield from self._finalize_candidates(edge_candidates)


class Permissions(PermissionProjector):
    """Evaluate "simple" identity permissions and return accepted permissions."""

    def __init__(
        self,
        resource_arn: str,
        lookup: "AWSLookup",
        actions: Collection[str] | None = None,
        *,
        permission_rows: Iterable[tuple | ProvisionalPermission] = (),
    ) -> None:
        """Initializes a shared Permissions class that takes the (re)source ARN and the AWSLookup as input, together with the actions that are in scope for the service. These are
        defined in the permissions/catalog.py file. This class contains all the methods required to evaluate identity-based permissions, but does not evaluate resource-specific permissions. These
        are implemented separately by a custom XPermissions class, such as S3Permissions.

        """
        self.resource_arn = resource_arn
        self.lookup = lookup
        self.actions = actions
        self._permission_rows = tuple(permission_rows)

    @cached_property
    def permissions(self) -> tuple[ProvisionalPermission, ...]:
        """Return permissions already allowed by IAM, boundaries, SCPs, and RCPs."""
        return tuple(
            ProvisionalPermission.from_lookup_row(row)
            for row in self._permission_rows
        )

    def identity_permissions(
        self,
        actions: Collection[str] | None = None,
        *,
        permissions: Iterable[ProvisionalPermission] | None = None,
    ) -> Iterator[EvaluatedPermission]:
        """Accept identity-derived permissions for ordinary same-account actions.

        Cross-account access requires a resource-based authorization path and is
        therefore excluded. Callers pass only actions that are not governed by a
        resource policy; the presence of an unrelated policy on the target does
        not change AWS authorization for those actions.
        """

        # Get all the current permissions for this resource from DuckDB
        rows = self.permissions if permissions is None else permissions

        for permission in rows:
            # Skip cross-account permissions, ie. where the principal account ID is different compared to the resource account id
            if (
                permission.resource_account_id is not None
                and permission.principal_account_id != permission.resource_account_id
            ):
                continue

            # Skip actions that are not in scope for this resource/service
            if actions is not None and permission.action not in actions:
                continue

            if permission.condition_evidence.has_resource_selectors:
                context = EvaluationContext.from_principal(
                    self.lookup,
                    permission.principal_arn,
                ).with_resource_account(
                    self.lookup,
                    permission.resource_account_id,
                )
                context = context.with_resource(
                    self.lookup,
                    permission.resource_arn,
                )
                resolved_evidence = permission.condition_evidence.resolve(
                    context,
                    permission.resource_arn,
                )
                if resolved_evidence is None:
                    continue
                permission = replace(
                    permission,
                    condition_evidence=resolved_evidence,
                )

            # So only yield permissions that are in scope, and not cross-account
            yield EvaluatedPermission.from_provisional(permission)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Apply the default AWS evaluation path for resources without policy exceptions."""
        yield from self.identity_permissions(self.actions)

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Return the final graph projection of effective AWS permissions. This is a combination of both "primitive" edges and "meta" edges"""

        # Yields valuated permissions. In this case, already evaluated by the DuckDB pipeline but filtered
        # for permissions that are in scope based on a list of resource-specific actions
        evaluated_permissions = self._evaluate_permissions()
        yield from self.project(evaluated_permissions)
