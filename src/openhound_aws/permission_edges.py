import json
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import cache
from typing import Protocol

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    PermissionEdgeProperties,
)
from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.derived import DERIVED_EDGE_DEFINITIONS
from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND
from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS

type PermissionRow = tuple[str, str, str, str]


class PermissionLookup(Protocol):
    """Lookup operations required while composing permission edges."""

    def principal_permissions(self, arn: str) -> list[PermissionRow]: ...

    def role_trusted_services(self, role_arn: str) -> list[str]: ...

    def ebs_root_instance_arns(self) -> frozenset[str]: ...

    def ssm_managed_instance_arns(self) -> frozenset[str]: ...

    def pretrust_assume_roles(
        self, principal_arn: str
    ) -> list[tuple[str, str]]: ...

    def managed_policy_principals(self, policy_arn: str) -> frozenset[str]: ...

    def permission_boundary(self, principal_arn: str) -> str | None: ...

    def ssm_parameter_encryption(
        self, parameter_arn: str
    ) -> tuple[str | None, str | None, str | None, str | None] | None: ...


@dataclass(frozen=True)
class Permission:
    resource_type: str
    resource_arn: str
    action: str
    edge_kind: str | None
    conditions: str
    composed: bool = False


@dataclass
class PermissionEvaluationContext:
    """Shared state passed to resource-specific permission evaluators."""

    start_node: AWSNode
    start: EdgePath
    end: EdgePath
    resource_type: str
    resource_arn: str
    permissions_by_kind: dict[str, Permission]
    permissions_by_action: dict[str, Permission]
    effective_permissions: dict[tuple[str, str], Permission]
    effective_actions: dict[tuple[str, str], Permission]
    ebs_root_instance_arns: frozenset[str]
    ssm_managed_instance_arns: frozenset[str]
    pretrust_assume_role_conditions: dict[str, str]
    lookup: PermissionLookup
    consumed: set[str]


@dataclass(frozen=True)
class PrincipalPermissionEvaluationContext:
    """Shared state for composites spanning multiple target resources."""

    start_node: AWSNode
    start: EdgePath
    permissions: tuple[Permission, ...]
    lookup: PermissionLookup
    consumed: set[str]


type ResourcePermissionEvaluator = Callable[
    [PermissionEvaluationContext], Iterator[Edge]
]
type PrincipalPermissionEvaluator = Callable[
    [PrincipalPermissionEvaluationContext], Iterator[Edge]
]


def merged_conditions(permissions: Iterable[Permission]) -> str:
    evidence: list[object] = []
    seen: set[str] = set()

    for permission in permissions:
        if not permission.conditions:
            continue
        try:
            value = json.loads(permission.conditions)
        except (json.JSONDecodeError, TypeError):
            value = permission.conditions

        for item in value if isinstance(value, list) else [value]:
            serialized = json.dumps(item, sort_keys=True)
            if serialized not in seen:
                seen.add(serialized)
                evidence.append(item)

    return json.dumps(evidence) if evidence else ""


def permission_edge(
    kind: str,
    start: EdgePath,
    end: EdgePath,
    evidence: Permission | Iterable[Permission],
    *,
    composed: bool = False,
    traversable: bool = False,
    services: str = "",
    services_via_trust_rewrite: str = "",
    has_trust_rewrite_path: bool = False,
) -> Edge:
    """Build a permission edge while preserving its condition evidence."""

    conditions = (
        evidence.conditions
        if isinstance(evidence, Permission)
        else merged_conditions(evidence)
    )
    return Edge(
        kind=kind,
        start=start,
        end=end,
        properties=PermissionEdgeProperties(
            composed=composed,
            traversable=traversable,
            conditions=conditions,
            has_conditions=bool(conditions),
            services=services,
            services_via_trust_rewrite=services_via_trust_rewrite,
            has_trust_rewrite_path=has_trust_rewrite_path,
        ),
    )


def account_id(resource_arn: str) -> str | None:
    parts = resource_arn.split(":", 5)
    return parts[4] if len(parts) == 6 and parts[4] else None


def _preferred_permission(permissions: Iterable[Permission]) -> Permission:
    return min(
        permissions,
        key=lambda permission: (bool(permission.conditions), permission.resource_arn),
    )


def _operator_matches_value(operator: str, actual: str, expected: object) -> bool:
    values = expected if isinstance(expected, list) else [expected]
    patterns = [value for value in values if isinstance(value, str)]
    base_operator = operator.rsplit(":", 1)[-1]
    if base_operator.endswith("IfExists"):
        base_operator = base_operator.removesuffix("IfExists")

    if base_operator in {"StringEquals", "ArnEquals"}:
        return actual in patterns
    if base_operator == "StringEqualsIgnoreCase":
        return actual.casefold() in {pattern.casefold() for pattern in patterns}
    if base_operator in {"StringLike", "ArnLike"}:
        return any(fnmatchcase(actual, pattern) for pattern in patterns)
    if base_operator in {"StringNotEquals", "ArnNotEquals"}:
        return actual not in patterns
    if base_operator == "StringNotEqualsIgnoreCase":
        return actual.casefold() not in {pattern.casefold() for pattern in patterns}
    if base_operator in {"StringNotLike", "ArnNotLike"}:
        return all(not fnmatchcase(actual, pattern) for pattern in patterns)
    return True


def condition_allows_context(
    conditions: str, context_values: dict[str, str]
) -> bool:
    if not conditions:
        return True
    try:
        scopes = json.loads(conditions)
    except (json.JSONDecodeError, TypeError):
        return True
    if not isinstance(scopes, list):
        return True

    for scope in scopes:
        alternatives = scope.get("alternatives", []) if isinstance(scope, dict) else []
        if not alternatives:
            continue

        possible_alternative = False
        for alternative in alternatives:
            condition = (
                alternative.get("condition", {})
                if isinstance(alternative, dict)
                else {}
            )
            context_checks: list[bool] = []
            if isinstance(condition, dict):
                for operator, entries in condition.items():
                    if not isinstance(entries, dict):
                        continue
                    for key, expected in entries.items():
                        actual = context_values.get(key.casefold())
                        if actual is not None:
                            context_checks.append(
                                _operator_matches_value(
                                    operator, actual, expected
                                )
                            )
            if not context_checks or all(context_checks):
                possible_alternative = True
                break

        if not possible_alternative:
            return False
    return True


def condition_allows_service(conditions: str, service_principal: str) -> bool:
    return condition_allows_context(
        conditions,
        {"iam:passedtoservice": service_principal},
    )


@cache
def _resource_permission_evaluators() -> dict[str, ResourcePermissionEvaluator]:
    # Resolve model evaluators at conversion time to avoid model/dispatcher imports.
    from openhound_aws.models.cloudformation import CloudFormationStack
    from openhound_aws.models.ec2_instance import EC2Instance
    from openhound_aws.models.kms import KMSKey
    from openhound_aws.models.role import Role
    from openhound_aws.models.ssm import SSMParameter
    from openhound_aws.models.user import User

    return {
        CloudFormationStack.resource_type: CloudFormationStack.evaluate_permissions,
        EC2Instance.resource_type: EC2Instance.evaluate_permissions,
        KMSKey.resource_type: KMSKey.evaluate_permissions,
        Role.resource_type: Role.evaluate_permissions,
        SSMParameter.resource_type: SSMParameter.evaluate_permissions,
        User.resource_type: User.evaluate_permissions,
    }


@cache
def _principal_permission_evaluators() -> dict[str, PrincipalPermissionEvaluator]:
    from openhound_aws.models.role import Role
    from openhound_aws.models.user import User

    return {
        nk.ROLE: Role.evaluate_principal_permissions,
        nk.USER: User.evaluate_principal_permissions,
    }


def compose_permission_edges(
    start_node: AWSNode,
    lookup: PermissionLookup,
) -> Iterator[Edge]:
    principal_arn = start_node.properties.arn
    if principal_arn is None:
        return

    permission_rows = lookup.principal_permissions(principal_arn)
    grouped: dict[tuple[str, str], list[Permission]] = defaultdict(list)
    all_permissions: list[Permission] = []
    for resource_type, resource_arn, action, conditions in permission_rows:
        permission = Permission(
            resource_type=resource_type,
            resource_arn=resource_arn,
            action=action,
            edge_kind=ACTION_TO_EDGE_KIND.get(action),
            conditions=conditions,
        )
        grouped[(resource_type, resource_arn)].append(permission)
        all_permissions.append(permission)

    permissions_by_account_action: dict[tuple[str, str], list[Permission]] = (
        defaultdict(list)
    )
    for resource_permissions in grouped.values():
        for permission in resource_permissions:
            resource_account_id = account_id(permission.resource_arn)
            if resource_account_id is not None:
                permissions_by_account_action[
                    (resource_account_id, permission.action)
                ].append(permission)

    effective_actions = {
        key: _preferred_permission(action_permissions)
        for key, action_permissions in permissions_by_account_action.items()
    }
    permissions_by_resource_action: dict[tuple[str, str], list[Permission]] = (
        defaultdict(list)
    )
    for permission in all_permissions:
        permissions_by_resource_action[
            (permission.resource_arn, permission.action)
        ].append(permission)
    effective_permissions = {
        key: _preferred_permission(action_permissions)
        for key, action_permissions in permissions_by_resource_action.items()
    }
    ebs_root_instance_arns = lookup.ebs_root_instance_arns()
    ssm_managed_instance_arns = lookup.ssm_managed_instance_arns()
    pretrust_assume_role_conditions = dict(
        lookup.pretrust_assume_roles(principal_arn)
    )

    start = EdgePath(value=start_node.id, match_by="id")
    principal_consumed: set[str] = set()
    principal_evaluator = _principal_permission_evaluators().get(start_node.kinds[0])
    if principal_evaluator is not None:
        yield from principal_evaluator(
            PrincipalPermissionEvaluationContext(
                start_node=start_node,
                start=start,
                permissions=tuple(all_permissions),
                lookup=lookup,
                consumed=principal_consumed,
            )
        )

    for (resource_type, resource_arn), resource_permissions in grouped.items():
        end = EdgePath(value=resource_arn, match_by="id")
        permissions_by_kind = {
            permission.edge_kind: permission
            for permission in resource_permissions
            if permission.edge_kind is not None
        }
        permissions_by_action = {
            permission.action: permission for permission in resource_permissions
        }
        emitted_permissions = list(resource_permissions)
        for derived_definition in DERIVED_EDGE_DEFINITIONS:
            if derived_definition.resource_type != resource_type:
                continue
            source = permissions_by_kind.get(derived_definition.source_kind)
            if source is None or derived_definition.kind in permissions_by_kind:
                continue
            derived = Permission(
                resource_type=source.resource_type,
                resource_arn=source.resource_arn,
                action=source.action,
                edge_kind=derived_definition.kind,
                conditions=source.conditions,
                composed=True,
            )
            permissions_by_kind[derived_definition.kind] = derived
            emitted_permissions.append(derived)
        consumed = set(principal_consumed)

        context = PermissionEvaluationContext(
            start_node=start_node,
            start=start,
            end=end,
            resource_type=resource_type,
            resource_arn=resource_arn,
            permissions_by_kind=permissions_by_kind,
            permissions_by_action=permissions_by_action,
            effective_permissions=effective_permissions,
            effective_actions=effective_actions,
            ebs_root_instance_arns=ebs_root_instance_arns,
            ssm_managed_instance_arns=ssm_managed_instance_arns,
            pretrust_assume_role_conditions=pretrust_assume_role_conditions,
            lookup=lookup,
            consumed=consumed,
        )
        evaluator = _resource_permission_evaluators().get(resource_type)
        if evaluator is not None:
            yield from evaluator(context)

        matched_meta_constituents: set[str] = set()
        for meta_definition in META_EDGE_DEFINITIONS:
            if meta_definition.resource_type != resource_type:
                continue
            if not meta_definition.constituents.issubset(permissions_by_kind):
                continue
            if not meta_definition.constituents.isdisjoint(consumed):
                continue
            if not meta_definition.constituents.isdisjoint(
                matched_meta_constituents
            ):
                continue

            constituent_permissions = [
                permissions_by_kind[kind]
                for kind in sorted(meta_definition.constituents)
            ]
            yield permission_edge(
                meta_definition.kind,
                start,
                end,
                constituent_permissions,
                composed=True,
                traversable=meta_definition.traversable,
            )
            matched_meta_constituents.update(meta_definition.constituents)

        for permission in emitted_permissions:
            if permission.edge_kind is None or permission.edge_kind in consumed:
                continue
            yield permission_edge(
                permission.edge_kind,
                start,
                end,
                permission,
                composed=permission.composed,
            )
