from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import (
    DirectGrantPermissionRow,
    EvaluatedPermission,
    PermissionEdgeCandidate,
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
KMS_UNUSABLE_KEY_STATES = frozenset(
    {"PendingDeletion", "PendingReplicaDeletion"}
)


class KMSPermissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        key_manager: str | None,
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | ProvisionalPermission] | None = None,
        direct_permission_rows: Iterable[
            tuple | DirectGrantPermissionRow
        ] | None = None,
        statement_rows: Iterable[
            tuple | ResourcePolicyStatementRow
        ] | None = None,
        key_state: str | None = None,
    ) -> None:
        """Bind key-policy and grant evaluation to one KMS key."""
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
            statement_rows=statement_rows or (),
            permission_rows=permission_rows or (),
            direct_permission_rows=direct_permission_rows or (),
        )
        self.key_manager = key_manager
        self.key_state = key_state
        self._direct_permissions = tuple(
            DirectGrantPermissionRow.from_lookup_row(row)
            for row in direct_permission_rows or ()
        )

    def supports_action(self, action: str) -> bool:
        """Return whether this key type supports the mapped KMS action."""
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        if self.key_manager == "AWS":
            return False
        return self.key_state not in KMS_UNUSABLE_KEY_STATES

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

        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None or (
                not statement.has_resource_policy_variables
                and not statement.matches_resource(self.resource_arn)
            ):
                continue

            matched_actions = tuple(
                action for action in actions if statement.matches_action(action)
            )
            if not matched_actions:
                continue

            for action in matched_actions:
                selected[action].append(row)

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
        return ProvisionalPermission.from_lookup_row(row)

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
        for row in self._permission_rows:
            evaluated = self._evaluate_identity_row(row)
            if evaluated is not None:
                yield evaluated

    def _sql_direct_permissions(self) -> Iterator[EvaluatedPermission]:
        """Consume SQL-final key-policy and KMS grant requests."""
        for row in self._direct_permissions:
            permission = self.evaluate_direct_grant_row(row)
            if permission is not None and self.supports_action(permission.action):
                yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine IAM/key-policy intersections, direct policy grants, and grants."""
        yield from self._identity_permissions()
        yield from self._sql_direct_permissions()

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
