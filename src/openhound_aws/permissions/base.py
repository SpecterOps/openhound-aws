from collections.abc import Collection, Iterable, Iterator
from dataclasses import replace
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS
from openhound_aws.permissions.catalog import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.evidence import require_condition_evidence
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


class PermissionProjector:
    """Project finalized AWS permission facts into primitive and meta candidates."""

    def _primitive_candidate(
        self,
        permission: EvaluatedPermission,
    ) -> PermissionEdgeCandidate | None:
        """Map one effective AWS action to its BloodHound edge definition."""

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

    def _meta_candidates(
        self,
        candidates: dict[str, PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Add BloodHound meta edges when all effective constituents exist."""
        if not candidates:
            return

        example = next(iter(candidates.values()))
        for definition in META_EDGE_DEFINITIONS:
            if definition.resource_type != example.resource_type:
                continue
            if not definition.constituents.issubset(candidates):
                continue
            constituents = [
                candidates[kind] for kind in sorted(definition.constituents)
            ]
            yield PermissionEdgeCandidate(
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
        """Preserve effective primitives and append their BloodHound meta edges."""

        # Group the permissions/edges by its principal_arn, resource_arn, resource_type group
        candidates_by_endpoint = self._consolidate_candidates(candidates)

        for candidates_by_kind in candidates_by_endpoint.values():
            yield from candidates_by_kind.values()

        for candidates_by_kind in candidates_by_endpoint.values():
            yield from self._meta_candidates(candidates_by_kind)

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
        are implemented seperately by a custom XPermissions class, such as S3Permissions.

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
