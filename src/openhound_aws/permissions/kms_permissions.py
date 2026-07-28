from collections.abc import Iterable, Iterator
from functools import cached_property
from time import perf_counter
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import (
    ResourcePolicyEvaluationMetrics,
    ResourcePolicyPermissions,
)
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    DirectGrantPermissionRow,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


KMS_PERMISSION_ACTIONS = actions_for_resource_type("kms:key")
KMS_CUSTOMER_MANAGED_ACTIONS = frozenset(
    {
        "kms:DisableKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
KMS_GRANT_OPERATION_ACTIONS = {
    "CreateGrant": "kms:CreateGrant",
    "Decrypt": "kms:Decrypt",
    "Encrypt": "kms:Encrypt",
    "GenerateDataKey": "kms:GenerateDataKey",
}


class KMSPermissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        key_manager: str | None,
        grants: list[dict],
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | ProvisionalPermission] | None = None,
        direct_permission_rows: Iterable[
            tuple | DirectGrantPermissionRow
        ] | None = None,
        statement_rows: Iterable[
            tuple | ResourcePolicyStatementRow
        ] | None = None,
        metrics: ResourcePolicyEvaluationMetrics | None = None,
    ) -> None:
        """Bind key-policy and grant evaluation to one KMS key."""
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
            statement_rows=statement_rows,
        )
        self.key_manager = key_manager
        self.grants = grants
        self._provided_permission_rows = (
            tuple(permission_rows) if permission_rows is not None else None
        )
        self._provided_direct_permissions = (
            tuple(
                DirectGrantPermissionRow.from_lookup_row(row)
                for row in direct_permission_rows
            )
            if direct_permission_rows is not None
            else None
        )
        self._metrics = metrics

    def _lookup_permissions(
        self,
    ) -> list[tuple] | tuple[tuple | ProvisionalPermission, ...]:
        """Use account-streamed permission rows without eagerly materializing them."""
        if self._provided_permission_rows is not None:
            return self._provided_permission_rows
        return super()._lookup_permissions()

    def supports_action(self, action: str) -> bool:
        """Return whether this key type supports the mapped KMS action."""
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        return not (
            self.key_manager == "AWS" and action in KMS_CUSTOMER_MANAGED_ACTIONS
        )

    def _evaluate_identity_permission(
        self,
        permission: ProvisionalPermission,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Intersect one IAM-approved action with this key's policy."""
        if not self.supports_action(permission.action):
            return None
        if context is not None and not permission.condition_evidence.allows(
            context,
            permission.resource_arn,
        ):
            return None
        statements = self._applicable_statements_by_action.get(
            permission.action,
            (),
        )
        decision = self.evaluate_resource_policy(
            self._request(
                permission.principal_arn,
                permission.principal_account_id,
                permission.action,
            ),
            require_allow=True,
            context=context,
            statements=statements,
            statements_match_action_resource=not any(
                (
                    statement is not None
                    and statement.has_resource_policy_variables
                )
                for statement in (
                    self._parsed_statement(row) for row in statements
                )
            ),
            metrics=self._metrics,
        )
        if not decision.allowed:
            return None
        return self._evaluated_provisional(permission, decision.condition_evidence)

    @cached_property
    def _applicable_statements_by_action(
        self,
    ) -> dict[str, tuple[ResourcePolicyStatementRow, ...]]:
        """Compile statements supported by this key once by concrete action."""
        actions = tuple(
            action
            for action in sorted(KMS_PERMISSION_ACTIONS)
            if self.supports_action(action)
        )
        selected = {action: [] for action in actions}
        selected_rows = 0
        dropped_rows = 0
        action_routes = 0

        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None or (
                not statement.has_resource_policy_variables
                and not statement.matches_resource(self.resource_arn)
            ):
                dropped_rows += 1
                continue

            matched_actions = tuple(
                action for action in actions if statement.matches_action(action)
            )
            if not matched_actions:
                dropped_rows += 1
                continue

            selected_rows += 1
            action_routes += len(matched_actions)
            for action in matched_actions:
                selected[action].append(row)

        if self._metrics is not None:
            self._metrics.preselected_statement_rows += selected_rows
            self._metrics.dropped_statement_rows += dropped_rows
            self._metrics.statement_action_routes += action_routes

        return {
            action: tuple(statements)
            for action, statements in selected.items()
        }

    def _materialize_permission(
        self,
        row: tuple | ProvisionalPermission,
    ) -> ProvisionalPermission:
        """Materialize condition evidence only after key-policy acceptance."""
        if isinstance(row, ProvisionalPermission):
            return row

        started = perf_counter() if self._metrics is not None else 0.0
        permission = ProvisionalPermission.from_lookup_row(row)
        if self._metrics is not None:
            self._metrics.materialized_permissions += 1
            self._metrics.permission_materialization_seconds += (
                perf_counter() - started
            )
        return permission

    def _evaluate_identity_row(
        self,
        row: tuple | ProvisionalPermission,
    ) -> EvaluatedPermission | None:
        """Evaluate one raw identity row before deserializing its evidence."""
        if isinstance(row, ProvisionalPermission):
            return self._evaluate_identity_permission(row)

        action = row[2]
        if not self.supports_action(action):
            return None

        statements = self._applicable_statements_by_action.get(action, ())
        decision = self.evaluate_resource_policy(
            self._request(row[0], row[1], action),
            require_allow=True,
            statements=statements,
            statements_match_action_resource=not any(
                (
                    statement is not None
                    and statement.has_resource_policy_variables
                    and statement_row.policy_version == "2012-10-17"
                )
                for statement_row in statements
                for statement in (self._parsed_statement(statement_row),)
            ),
            metrics=self._metrics,
        )
        if not decision.allowed:
            return None

        permission = self._materialize_permission(row)
        return self._evaluated_provisional(
            permission,
            decision.condition_evidence,
        )

    @cached_property
    def _identity_permissions_by_principal_action(
        self,
    ) -> dict[tuple[str, str], tuple[ProvisionalPermission, ...]]:
        """Index IAM-approved key actions for service prerequisite checks."""
        grouped: dict[tuple[str, str], list[ProvisionalPermission]] = {}
        for permission in self.permissions:
            grouped.setdefault(
                (permission.principal_arn, permission.action),
                [],
            ).append(permission)
        return {key: tuple(values) for key, values in grouped.items()}

    def identity_permission(
        self,
        principal_arn: str,
        action: str,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Return the best effective key permission for a principal and action."""
        accepted = tuple(
            evaluated
            for permission in self._identity_permissions_by_principal_action.get(
                (principal_arn, action),
                (),
            )
            if (evaluated := self._evaluate_identity_permission(permission, context))
            is not None
        )
        if not accepted:
            return None
        return min(
            accepted,
            key=lambda permission: bool(permission.condition_evidence),
        )

    def _identity_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate every IAM-approved key action against the key policy."""
        for row in self._lookup_permissions():
            if self._metrics is not None:
                self._metrics.permission_rows += 1
            evaluated = self._evaluate_identity_row(row)
            if evaluated is not None:
                yield evaluated

    def _direct_source_permission(
        self,
        request: PermissionRequest,
        *,
        boundary_mode: BoundaryMode,
        require_key_policy_allow: bool,
        source_condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission | None:
        """Apply key policy and generic ceilings to a direct KMS grant source."""
        decision = self.evaluate_direct_grant(
            request,
            boundary_mode,
            require_policy_allow=require_key_policy_allow,
        )
        if not decision.allowed:
            return None
        return self._evaluated_permission(
            request,
            (source_condition_evidence or ConditionEvidence()).require(
                decision.condition_evidence
            ),
        )

    def _direct_key_policy_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate exact same-account IAM principals named by key policy."""
        for action in KMS_PERMISSION_ACTIONS:
            if not self.supports_action(action):
                continue
            for principal_arn in self.exact_principals(action):
                principal_account_id = self.principal_account_id(principal_arn)
                if principal_account_id != self.resource_account_id:
                    continue
                permission = self._direct_source_permission(
                    self._request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=(
                        BoundaryMode.REQUIRE_ALLOW
                        if ":role/" in principal_arn
                        else BoundaryMode.DENY_ONLY
                    ),
                    require_key_policy_allow=True,
                )
                if permission is not None:
                    yield permission

    def _grant_condition_evidence(self, grant: dict) -> ConditionEvidence:
        """Preserve request-time KMS grant constraints as unresolved evidence."""
        constraints = grant.get("Constraints")
        if not constraints:
            return ConditionEvidence()
        return ConditionEvidence.from_scope(
            evaluation_type="kms_grant",
            evaluation_scope=self.resource_arn,
            statement_id=grant.get("GrantId"),
            condition=constraints,
        )

    def _grant_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate collected KMS grants as an independent authorization source."""
        for grant in self.grants:
            principal_arn = grant.get("GranteePrincipal")
            if not isinstance(principal_arn, str):
                continue
            principal_account_id = self.principal_account_id(principal_arn)
            if principal_account_id is None:
                continue
            for operation in grant.get("Operations", []):
                action = KMS_GRANT_OPERATION_ACTIONS.get(operation)
                if action is None or not self.supports_action(action):
                    continue
                permission = self._direct_source_permission(
                    self._request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_key_policy_allow=False,
                    source_condition_evidence=self._grant_condition_evidence(grant),
                )
                if permission is not None:
                    yield permission

    def _sql_direct_permissions(self) -> Iterator[EvaluatedPermission]:
        """Consume SQL-final key-policy and KMS grant requests."""
        if self._provided_direct_permissions is not None:
            for row in self._provided_direct_permissions:
                permission = self.evaluate_direct_grant_row(row)
                if permission is not None and self.supports_action(permission.action):
                    yield permission
            return

        for permission in self.direct_grant_permissions(actions=KMS_PERMISSION_ACTIONS):
            if self.supports_action(permission.action):
                yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine IAM/key-policy intersections, direct policy grants, and grants."""
        yield from self._identity_permissions()
        if self._provided_direct_permissions is not None:
            yield from self._sql_direct_permissions()
            return
        if self.sql_direct_grants_available:
            yield from self._sql_direct_permissions()
            return
        yield from self._direct_key_policy_permissions()
        yield from self._grant_permissions()

    def _edge_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project KMS actions and the CreateGrant self-escalation implication."""
        for permission in permissions:
            candidate = self._primitive_candidate(permission)
            if candidate is None:
                continue

            yield candidate

            # CreateGrant lets the principal name itself as the grant recipient.
            if permission.action == "kms:CreateGrant":
                yield PermissionEdgeCandidate(
                    principal_arn=permission.principal_arn,
                    resource_arn=permission.resource_arn,
                    resource_type=permission.resource_type,
                    kind=ek.CAN_SELF_GRANT_KMS_OPS,
                    condition_evidence=permission.condition_evidence,
                )
