"""Conversion-time evaluation of pre-resolved identity-policy routes."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from itertools import chain
from typing import TYPE_CHECKING, cast

from pyroaring import BitMap

from openhound_aws.permissions.catalog import ACTION_TO_EVALUATION_OWNER
from openhound_aws.permissions.constraints import (
    PreparedConstraintStatement,
    PreparedPrincipalConstraints,
    evaluate_identity_request_constraints_batch,
    prepare_constraint_statements,
    prepare_principal_constraints,
)
from openhound_aws.permissions.ec2_permissions import EC2_VOLUME_SWAP_ACTIONS
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    empty_condition_evidence,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.route_bitmaps import (
    decode_principal_route_maps,
    deserialize_route_outcomes,
)
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    PermissionRequest,
    PrincipalConstraintInput,
    S3PermissionCandidateRow,
)
from openhound_aws.statements import ConditionResult, EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


@dataclass(frozen=True, slots=True)
class _IdentityRoute:
    principal_arn: str
    principal_account_id: str
    action: str
    evaluation_arn: str
    evaluation_account_id: str | None
    evaluation_resource_type: str
    output_arn: str
    output_account_id: str | None
    output_resource_type: str
    resource_has_policy: bool


@dataclass(frozen=True, slots=True)
class EvaluatedIdentityRoute:
    """One allowed identity route before graph-target consolidation."""

    principal_arn: str
    principal_account_id: str
    action: str
    evaluation_arn: str
    evaluation_account_id: str | None
    evaluation_resource_type: str
    output_arn: str
    output_account_id: str | None
    output_resource_type: str
    resource_has_policy: bool
    condition_evidence: ConditionEvidence


@dataclass(frozen=True, slots=True)
class AccountIdentityPermissionRows:
    """Consolidated identity rows shared by one account's edge families."""

    identity_final: tuple[tuple, ...]
    principal: tuple[tuple, ...]
    eks: tuple[tuple, ...]
    role: tuple[tuple, ...]
    kms: tuple[tuple, ...]
    lambda_: tuple[tuple, ...]
    ec2: tuple[tuple, ...]
    ssm: tuple[tuple, ...]
    s3: tuple[S3PermissionCandidateRow, ...]
    all: tuple[tuple, ...] = ()


class _DeferredSyntheticSelectorContext(EvaluationContext):
    """Keep variable selectors unresolved for deliberately synthetic targets."""

    def resolve_resource_selector(
        self,
        selector: str,
        *,
        variables_enabled: bool = True,
    ) -> list[str] | None:
        if variables_enabled and "${" in selector:
            return None
        return super().resolve_resource_selector(
            selector,
            variables_enabled=variables_enabled,
        )


class ConversionIdentityEvaluator:
    """Evaluate pre-resolved identity routes requested by the converter."""

    def __init__(self, lookup: AWSLookup) -> None:
        self.lookup = lookup
        self._principal_inputs: dict[str, PrincipalConstraintInput] = {}
        self._principal_programs: dict[str, str] = {}
        self._principal_statements: dict[
            str,
            tuple[PreparedConstraintStatement, ...],
        ] = {}
        self._organization_programs: dict[tuple[str, str], str] = {}
        self._organization_statements: dict[
            tuple[str, str | None],
            tuple[PreparedConstraintStatement, ...],
        ] = {}
        self._organization_scopes: dict[tuple[str, str | None], tuple[str, ...]] = {}
        self._prepared: dict[
            tuple[str, str, str | None],
            PreparedPrincipalConstraints,
        ] = {}
        self._resource_tags: dict[str, str | None] = {}
        self._account_context: dict[str, tuple[str | None, str | None]] = {}
        self.load_programs(self.lookup._identity_evaluation_programs)
        self._broad_principals_by_action: dict[
            int,
            tuple[tuple[str, str], ...],
        ] = {}
        self.load_broad_principal_actions(
            self.lookup._identity_broad_principal_actions
        )

    def load_programs(self, programs: Collection[dict]) -> None:
        """Prepare a compact catalog loaded with route-completion metadata."""
        for item in programs:
            evaluation_type = item["evaluation_type"]
            program_key = item["program_key"]
            program = item["program"]
            if evaluation_type == "principal":
                self._principal_programs[program_key] = program
            else:
                self._organization_programs[evaluation_type, program_key] = program

    def load_broad_principal_actions(self, routes: Collection[dict]) -> None:
        """Load factored broad principal/action templates from route metadata."""
        grouped: dict[int, list[tuple[str, str]]] = defaultdict(list)
        for route in routes:
            grouped[int(route["action_id"])].append(
                (
                    str(route["principal_arn"]),
                    str(route["principal_account_id"]),
                )
            )
        self._broad_principals_by_action = {
            action_id: tuple(dict.fromkeys(principals))
            for action_id, principals in grouped.items()
        }

    def _broad_candidates(
        self,
        *,
        action_id: int,
        action: str,
        target: dict,
        output_arn: str,
        output_account_id: str | None,
        output_resource_type: str,
        flags: int,
        principal_arn: str | None,
        principal_account_id: str | None,
        same_account: bool,
    ) -> Iterator[_IdentityRoute]:
        """Expand one target dimension only across its broad principals."""
        evaluation_account_id = target["evaluation_account_id"]
        for broad_principal_arn, broad_principal_account_id in (
            self._broad_principals_by_action.get(action_id, ())
        ):
            if principal_arn is not None and broad_principal_arn != principal_arn:
                continue
            if (
                principal_account_id is not None
                and broad_principal_account_id != principal_account_id
            ):
                continue
            if flags & 2 and broad_principal_account_id != evaluation_account_id:
                continue
            route_same_account = (
                output_account_id is None
                or broad_principal_account_id == output_account_id
            )
            if same_account and not route_same_account:
                continue
            yield _IdentityRoute(
                principal_arn=broad_principal_arn,
                principal_account_id=broad_principal_account_id,
                action=action,
                evaluation_arn=target["evaluation_arn"],
                evaluation_account_id=evaluation_account_id,
                evaluation_resource_type=target["evaluation_resource_type"],
                output_arn=output_arn,
                output_account_id=output_account_id,
                output_resource_type=output_resource_type,
                resource_has_policy=bool(flags & 1),
            )

    @staticmethod
    def _statement_rows(
        statements: list[dict[str, object]] | None,
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return tuple(
            ConstraintPolicyStatementRow(
                statement_id=str(statement["statement_id"]),
                evaluation_type=str(statement["evaluation_type"]),
                evaluation_scope=str(statement["evaluation_scope"]),
                policy_identifier=str(statement["policy_identifier"]),
                statement_json=str(statement["statement_json"]),
                condition=cast(str | None, statement.get("condition")),
                policy_version=cast(
                    str | None,
                    statement.get("policy_version"),
                ),
            )
            for statement in statements or ()
        )

    def _load_principal_program(self, program: str) -> None:
        payload = json.loads(program)
        principal_arn = payload["principal_arn"]
        if principal_arn in self._principal_inputs:
            return
        condition_values = (
            (
                payload["account_id"],
                payload["principal_type"],
                payload["username"],
                payload["userid"],
                payload["tags"],
                payload["principal_tags_known"],
                payload["org_id"],
                payload["org_path"],
            )
            if payload["has_context"]
            else None
        )
        statements = self._statement_rows(payload.get("statements"))
        principal = PrincipalConstraintInput(
            principal_arn=principal_arn,
            condition_values=condition_values,
            has_boundary=payload["has_boundary"],
            statements=statements,
        )
        self._principal_inputs[principal_arn] = principal
        self._principal_statements[principal_arn] = prepare_constraint_statements(
            statements
        )

    def _load_organization_program(
        self,
        evaluation_type: str,
        account_id: str,
        program: str,
    ) -> None:
        key = evaluation_type, account_id
        if key in self._organization_statements:
            return
        payload = json.loads(program)
        self._organization_statements[key] = prepare_constraint_statements(
            self._statement_rows(payload.get("statements"))
        )
        self._organization_scopes[key] = tuple(
            payload.get("required_scopes") or ()
        )

    def _candidate_routes(
        self,
        *,
        output_arn: str | None = None,
        principal_arn: str | None = None,
        principal_account_id: str | None = None,
        output_account_id: str | None = None,
        evaluation_owner: str | None = None,
        output_resource_type: str | None = None,
        actions: Collection[str] | None = None,
        same_account: bool = False,
        partitions: Collection[tuple] | None = None,
    ) -> tuple[_IdentityRoute, ...]:
        if output_arn is not None:
            return self._resource_candidate_routes(
                output_arn,
                principal_arn=principal_arn,
                principal_account_id=principal_account_id,
                output_account_id=output_account_id,
                evaluation_owner=evaluation_owner,
                output_resource_type=output_resource_type,
                actions=actions,
                same_account=same_account,
            )
        filters: list[str] = []
        parameters: list[object] = []
        if principal_arn is not None:
            filters.append(
                "(list_contains(principal_arns, ?) "
                "OR list_contains(broad_principal_arns, ?))"
            )
            parameters.append(principal_arn)
            parameters.append(principal_arn)
        if principal_account_id is not None:
            filters.append(
                "(list_contains(principal_account_ids, ?) "
                "OR list_contains(broad_principal_account_ids, ?))"
            )
            parameters.append(principal_account_id)
            parameters.append(principal_account_id)
        if output_account_id is not None:
            filters.append("list_contains(output_account_ids, ?)")
            parameters.append(output_account_id)
        if evaluation_owner is not None:
            filters.append("list_contains(evaluation_owners, ?)")
            parameters.append(evaluation_owner)
        if output_resource_type is not None:
            filters.append("list_contains(output_resource_types, ?)")
            parameters.append(output_resource_type)
        if actions is not None:
            requested_actions = tuple(dict.fromkeys(actions))
            if not requested_actions:
                return ()
            filters.append("list_has_any(actions, ?)")
            parameters.append(list(requested_actions))
        where_clause = " AND ".join(filters) if filters else "TRUE"
        if partitions is None:
            partitions = self.lookup._find_all_objects(
                f"""SELECT
                    evaluation_account_id,
                    resource_org_id,
                    resource_org_path,
                    action_dimensions,
                    principals,
                    evaluation_targets,
                    output_resources,
                    route_bitmap_codec,
                    route_bitmap_version,
                    route_dimensions,
                    principal_route_maps,
                    broad_route_action_ids,
                    broad_route_evaluation_target_ids,
                    broad_route_output_resource_ids,
                    broad_route_flags
                FROM {self.lookup.schema}.identity_route_partitions
                WHERE {where_clause}""",
                parameters,
            )
        candidates: list[_IdentityRoute] = []
        requested_action_set = set(actions) if actions is not None else None
        for (
            partition_account_id,
            resource_org_id,
            resource_org_path,
            action_dimensions,
            principals,
            evaluation_targets,
            output_resources,
            route_bitmap_codec,
            route_bitmap_version,
            route_dimensions,
            principal_route_maps,
            broad_route_action_ids,
            broad_route_evaluation_target_ids,
            broad_route_output_resource_ids,
            broad_route_flags,
        ) in partitions:
            if partition_account_id is not None:
                self._account_context[partition_account_id] = (
                    resource_org_id,
                    resource_org_path,
                )
            actions_by_id = {
                action["action_id"]: action for action in action_dimensions
            }
            principals_by_id = {
                principal["principal_id"]: principal for principal in principals
            }
            targets_by_id = {
                target["evaluation_target_id"]: target
                for target in evaluation_targets
            }
            for target in evaluation_targets:
                self._resource_tags[target["evaluation_arn"]] = target[
                    "resource_tags"
                ]
            resources_by_id = {
                resource["output_resource_id"]: resource
                for resource in output_resources
            }
            included_principal_ids = (
                {
                    int(principal["principal_id"])
                    for principal in principals
                    if (
                        principal_arn is None
                        or principal["principal_arn"] == principal_arn
                    )
                    and (
                        principal_account_id is None
                        or principal["principal_account_id"]
                        == principal_account_id
                    )
                }
                if principal_arn is not None or principal_account_id is not None
                else None
            )
            for action_id, principal_id, target_id, resource_id, flags in (
                decode_principal_route_maps(
                    route_bitmap_codec,
                    route_bitmap_version,
                    route_dimensions,
                    principal_route_maps,
                    included_principal_ids,
                )
            ):
                action_dimension = actions_by_id[action_id]
                action = action_dimension["action"]
                if (
                    evaluation_owner is not None
                    and action_dimension["evaluation_owner"] != evaluation_owner
                ):
                    continue
                if (
                    requested_action_set is not None
                    and action not in requested_action_set
                ):
                    continue
                if same_account and not flags & 2:
                    continue
                principal = principals_by_id[principal_id]
                target = targets_by_id[target_id]
                resource = resources_by_id[resource_id]
                if output_arn is not None and resource["output_arn"] != output_arn:
                    continue
                if (
                    principal_arn is not None
                    and principal["principal_arn"] != principal_arn
                ):
                    continue
                if (
                    principal_account_id is not None
                    and principal["principal_account_id"] != principal_account_id
                ):
                    continue
                if (
                    output_account_id is not None
                    and resource["output_account_id"] != output_account_id
                ):
                    continue
                if (
                    output_resource_type is not None
                    and resource["output_resource_type"] != output_resource_type
                ):
                    continue
                candidates.append(
                    _IdentityRoute(
                        principal_arn=principal["principal_arn"],
                        principal_account_id=principal["principal_account_id"],
                        action=action,
                        evaluation_arn=target["evaluation_arn"],
                        evaluation_account_id=target["evaluation_account_id"],
                        evaluation_resource_type=target[
                            "evaluation_resource_type"
                        ],
                        output_arn=resource["output_arn"],
                        output_account_id=resource["output_account_id"],
                        output_resource_type=resource["output_resource_type"],
                        resource_has_policy=bool(flags & 1),
                    )
                )

            for action_id, target_id, resource_id, flags in zip(
                broad_route_action_ids,
                broad_route_evaluation_target_ids,
                broad_route_output_resource_ids,
                broad_route_flags,
                strict=True,
            ):
                action_dimension = actions_by_id[action_id]
                action = action_dimension["action"]
                if (
                    evaluation_owner is not None
                    and action_dimension["evaluation_owner"] != evaluation_owner
                ):
                    continue
                if (
                    requested_action_set is not None
                    and action not in requested_action_set
                ):
                    continue
                target = targets_by_id[target_id]
                resource = resources_by_id[resource_id]
                if (
                    output_account_id is not None
                    and resource["output_account_id"] != output_account_id
                ):
                    continue
                if (
                    output_resource_type is not None
                    and resource["output_resource_type"] != output_resource_type
                ):
                    continue
                candidates.extend(
                    self._broad_candidates(
                        action_id=action_id,
                        action=action,
                        target=target,
                        output_arn=resource["output_arn"],
                        output_account_id=resource["output_account_id"],
                        output_resource_type=resource["output_resource_type"],
                        flags=flags,
                        principal_arn=principal_arn,
                        principal_account_id=principal_account_id,
                        same_account=same_account,
                    )
                )

        return self._sorted_routes(candidates)

    @staticmethod
    def _sorted_routes(
        candidates: Collection[_IdentityRoute],
    ) -> tuple[_IdentityRoute, ...]:
        """Return the stable route order used by persisted outcome IDs."""
        return tuple(
            sorted(
                candidates,
                key=lambda route: (
                    route.principal_arn,
                    route.action,
                    route.evaluation_account_id is None,
                    route.evaluation_account_id or "",
                    route.evaluation_arn,
                    route.output_arn,
                ),
            )
        )

    def candidate_routes_from_aligned_ids(
        self,
        *,
        partition_account_id: str | None,
        resource_org_id: str | None,
        resource_org_path: str | None,
        action_dimensions: Collection[dict],
        principals: Collection[dict],
        evaluation_targets: Collection[dict],
        output_resources: Collection[dict],
        route_action_ids: Collection[int] = (),
        route_principal_ids: Collection[int] = (),
        route_evaluation_target_ids: Collection[int] = (),
        route_output_resource_ids: Collection[int] = (),
        route_flags: Collection[int] = (),
        broad_route_action_ids: Collection[int] = (),
        broad_route_evaluation_target_ids: Collection[int] = (),
        broad_route_output_resource_ids: Collection[int] = (),
        broad_route_flags: Collection[int] = (),
    ) -> tuple[_IdentityRoute, ...]:
        """Build one bounded route universe before its integer arrays are encoded."""
        if partition_account_id is not None:
            self._account_context[partition_account_id] = (
                resource_org_id,
                resource_org_path,
            )
        actions_by_id = {
            int(action["action_id"]): action for action in action_dimensions
        }
        principals_by_id = {
            int(principal["principal_id"]): principal for principal in principals
        }
        targets_by_id = {
            int(target["evaluation_target_id"]): target
            for target in evaluation_targets
        }
        resources_by_id = {
            int(resource["output_resource_id"]): resource
            for resource in output_resources
        }
        for target in evaluation_targets:
            self._resource_tags[target["evaluation_arn"]] = target["resource_tags"]

        candidates: list[_IdentityRoute] = []
        for action_id, principal_id, target_id, resource_id, flags in zip(
            route_action_ids,
            route_principal_ids,
            route_evaluation_target_ids,
            route_output_resource_ids,
            route_flags,
            strict=True,
        ):
            principal = principals_by_id[int(principal_id)]
            target = targets_by_id[int(target_id)]
            resource = resources_by_id[int(resource_id)]
            candidates.append(
                _IdentityRoute(
                    principal_arn=principal["principal_arn"],
                    principal_account_id=principal["principal_account_id"],
                    action=actions_by_id[int(action_id)]["action"],
                    evaluation_arn=target["evaluation_arn"],
                    evaluation_account_id=target["evaluation_account_id"],
                    evaluation_resource_type=target["evaluation_resource_type"],
                    output_arn=resource["output_arn"],
                    output_account_id=resource["output_account_id"],
                    output_resource_type=resource["output_resource_type"],
                    resource_has_policy=bool(int(flags) & 1),
                )
            )

        for action_id, target_id, resource_id, flags in zip(
            broad_route_action_ids,
            broad_route_evaluation_target_ids,
            broad_route_output_resource_ids,
            broad_route_flags,
            strict=True,
        ):
            target = targets_by_id[int(target_id)]
            resource = resources_by_id[int(resource_id)]
            candidates.extend(
                self._broad_candidates(
                    action_id=int(action_id),
                    action=actions_by_id[int(action_id)]["action"],
                    target=target,
                    output_arn=resource["output_arn"],
                    output_account_id=resource["output_account_id"],
                    output_resource_type=resource["output_resource_type"],
                    flags=int(flags),
                    principal_arn=None,
                    principal_account_id=None,
                    same_account=False,
                )
            )

        return self._sorted_routes(candidates)

    def _resource_candidate_routes(
        self,
        output_arn: str,
        *,
        principal_arn: str | None,
        principal_account_id: str | None,
        output_account_id: str | None,
        evaluation_owner: str | None,
        output_resource_type: str | None,
        actions: Collection[str] | None,
        same_account: bool,
    ) -> tuple[_IdentityRoute, ...]:
        """Load one pre-resolved resource bundle with one equality query."""
        requested_actions = set(actions) if actions is not None else None
        if requested_actions is not None and not requested_actions:
            return ()
        bundles = self.lookup._find_all_objects(
            f"""SELECT
                output_account_id,
                output_resource_type,
                action_dimensions,
                principals,
                evaluation_targets,
                route_action_ids,
                route_principal_ids,
                route_evaluation_target_ids,
                route_flags,
                broad_route_action_ids,
                broad_route_evaluation_target_ids,
                broad_route_flags
            FROM {self.lookup.schema}.identity_resource_route_bundles
            WHERE output_arn = ?""",
            [output_arn],
        )
        candidates: list[_IdentityRoute] = []
        for (
            bundle_account_id,
            bundle_resource_type,
            action_dimensions,
            principals,
            evaluation_targets,
            route_action_ids,
            route_principal_ids,
            route_evaluation_target_ids,
            route_flags,
            broad_route_action_ids,
            broad_route_evaluation_target_ids,
            broad_route_flags,
        ) in bundles:
            if output_account_id is not None and bundle_account_id != output_account_id:
                continue
            if (
                output_resource_type is not None
                and bundle_resource_type != output_resource_type
            ):
                continue
            actions_by_id = {
                action["action_id"]: action for action in action_dimensions
            }
            principals_by_id = {
                principal["principal_id"]: principal for principal in principals
            }
            targets_by_id = {
                target["evaluation_target_id"]: target
                for target in evaluation_targets
            }
            for target in evaluation_targets:
                evaluation_arn = target["evaluation_arn"]
                self._resource_tags[evaluation_arn] = target["resource_tags"]
                evaluation_account_id = target["evaluation_account_id"]
                if evaluation_account_id is not None:
                    self._account_context[evaluation_account_id] = (
                        target["resource_org_id"],
                        target["resource_org_path"],
                    )
            for action_id, principal_id, target_id, flags in zip(
                route_action_ids,
                route_principal_ids,
                route_evaluation_target_ids,
                route_flags,
                strict=True,
            ):
                action_dimension = actions_by_id[action_id]
                action = action_dimension["action"]
                if (
                    evaluation_owner is not None
                    and action_dimension["evaluation_owner"] != evaluation_owner
                ):
                    continue
                if requested_actions is not None and action not in requested_actions:
                    continue
                if same_account and not flags & 2:
                    continue
                principal = principals_by_id[principal_id]
                if (
                    principal_arn is not None
                    and principal["principal_arn"] != principal_arn
                ):
                    continue
                if (
                    principal_account_id is not None
                    and principal["principal_account_id"] != principal_account_id
                ):
                    continue
                target = targets_by_id[target_id]
                candidates.append(
                    _IdentityRoute(
                        principal_arn=principal["principal_arn"],
                        principal_account_id=principal["principal_account_id"],
                        action=action,
                        evaluation_arn=target["evaluation_arn"],
                        evaluation_account_id=target["evaluation_account_id"],
                        evaluation_resource_type=target[
                            "evaluation_resource_type"
                        ],
                        output_arn=output_arn,
                        output_account_id=bundle_account_id,
                        output_resource_type=bundle_resource_type,
                        resource_has_policy=bool(flags & 1),
                    )
                )
            for action_id, target_id, flags in zip(
                broad_route_action_ids,
                broad_route_evaluation_target_ids,
                broad_route_flags,
                strict=True,
            ):
                action_dimension = actions_by_id[action_id]
                action = action_dimension["action"]
                if (
                    evaluation_owner is not None
                    and action_dimension["evaluation_owner"] != evaluation_owner
                ):
                    continue
                if requested_actions is not None and action not in requested_actions:
                    continue
                target = targets_by_id[target_id]
                candidates.extend(
                    self._broad_candidates(
                        action_id=action_id,
                        action=action,
                        target=target,
                        output_arn=output_arn,
                        output_account_id=bundle_account_id,
                        output_resource_type=bundle_resource_type,
                        flags=flags,
                        principal_arn=principal_arn,
                        principal_account_id=principal_account_id,
                        same_account=same_account,
                    )
                )
        return tuple(
            sorted(
                candidates,
                key=lambda route: (
                    route.principal_arn,
                    route.action,
                    route.evaluation_account_id is None,
                    route.evaluation_account_id or "",
                    route.evaluation_arn,
                    route.output_arn,
                ),
            )
        )

    def _load_principals(self, routes: Collection[_IdentityRoute]) -> None:
        missing = tuple(
            dict.fromkeys(
                route.principal_arn
                for route in routes
                if route.principal_arn not in self._principal_inputs
            )
        )
        if not missing:
            return
        unavailable: list[str] = []
        for principal_arn in missing:
            program = self._principal_programs.get(principal_arn)
            if program is None:
                unavailable.append(principal_arn)
            else:
                self._load_principal_program(program)
        if unavailable:
            raise RuntimeError(
                "Identity route metadata is missing principal programs: "
                + ", ".join(unavailable)
            )

    def _organization_program(
        self,
        evaluation_type: str,
        account_id: str | None,
    ) -> tuple[tuple[PreparedConstraintStatement, ...], tuple[str, ...]]:
        key = evaluation_type, account_id
        if key not in self._organization_statements:
            program = (
                self._organization_programs.get((evaluation_type, account_id))
                if account_id is not None
                else None
            )
            if program is not None and account_id is not None:
                self._load_organization_program(
                    evaluation_type,
                    account_id,
                    program,
                )
            else:
                self._organization_statements[key] = ()
                self._organization_scopes[key] = ()
        return self._organization_statements[key], self._organization_scopes[key]

    def _prepared_constraints(
        self,
        route: _IdentityRoute,
    ) -> PreparedPrincipalConstraints:
        key = route.principal_arn, route.action, route.evaluation_account_id
        if key not in self._prepared:
            principal = self._principal_inputs[route.principal_arn]
            scp_statements, scp_scopes = self._organization_program(
                "scp",
                route.principal_account_id,
            )
            rcp_statements, rcp_scopes = self._organization_program(
                "rcp",
                route.evaluation_account_id,
            )
            self._prepared[key] = prepare_principal_constraints(
                route.action,
                self._principal_statements[route.principal_arn],
                has_boundary=principal.has_boundary,
                scp_statements=scp_statements,
                scp_scopes=scp_scopes,
                rcp_statements=rcp_statements,
                rcp_scopes=rcp_scopes,
            )
        return self._prepared[key]

    def _allowed_routes(
        self,
        routes: tuple[_IdentityRoute, ...],
    ) -> tuple[EvaluatedIdentityRoute, ...]:
        if not routes:
            return ()
        self._load_principals(routes)
        grouped: dict[
            tuple[str, str, str | None, str, str | None],
            list[_IdentityRoute],
        ] = defaultdict(list)
        for route in routes:
            resource_tags = self._resource_tags.get(route.evaluation_arn)
            grouped[
                (
                    route.principal_arn,
                    route.action,
                    route.evaluation_account_id,
                    route.evaluation_resource_type,
                    resource_tags,
                )
            ].append(route)

        allowed_routes: list[EvaluatedIdentityRoute] = []
        for (
            principal_arn,
            action,
            evaluation_account_id,
            evaluation_resource_type,
            resource_tags,
        ), grouped_routes in grouped.items():
            first = grouped_routes[0]
            principal = self._principal_inputs[principal_arn]
            context_type = (
                _DeferredSyntheticSelectorContext
                if evaluation_resource_type == "eks:access-entry"
                else EvaluationContext
            )
            context = context_type.from_principal_values(
                principal_arn,
                principal.condition_values,
            )
            resource_organization = (
                self._account_context.get(evaluation_account_id)
                if evaluation_account_id is not None
                else None
            )
            context = context.model_copy(
                update={
                    "resource_account_id": evaluation_account_id,
                    "resource_org_id": resource_organization[0]
                    if resource_organization
                    else None,
                    "resource_org_paths": [resource_organization[1]]
                    if resource_organization and resource_organization[1]
                    else None,
                    "resource_tags": EvaluationContext._parse_tags(resource_tags)
                    if resource_tags is not None
                    else None
                }
            )
            evaluation_arns = tuple(
                dict.fromkeys(route.evaluation_arn for route in grouped_routes)
            )
            request = PermissionRequest(
                principal_arn=principal_arn,
                principal_account_id=first.principal_account_id,
                action=action,
                resource_arn=evaluation_arns[0],
                resource_account_id=evaluation_account_id,
            )
            decisions = evaluate_identity_request_constraints_batch(
                self.lookup,
                request,
                evaluation_arns,
                context=context,
                prepared=self._prepared_constraints(first),
                static_selector_cache={},
            )
            decisions_by_arn = dict(zip(evaluation_arns, decisions, strict=True))
            for route in grouped_routes:
                decision = decisions_by_arn[route.evaluation_arn]
                if not decision.allowed:
                    continue
                if action == "sts:AssumeRole" and principal_arn == route.output_arn:
                    continue
                allowed_routes.append(
                    EvaluatedIdentityRoute(
                        principal_arn=route.principal_arn,
                        principal_account_id=route.principal_account_id,
                        action=route.action,
                        evaluation_arn=route.evaluation_arn,
                        evaluation_account_id=route.evaluation_account_id,
                        evaluation_resource_type=route.evaluation_resource_type,
                        output_arn=route.output_arn,
                        output_account_id=route.output_account_id,
                        output_resource_type=route.output_resource_type,
                        resource_has_policy=route.resource_has_policy,
                        condition_evidence=decision.condition_evidence,
                    )
                )

        return tuple(allowed_routes)

    def classify_route_outcomes(
        self,
        routes: tuple[_IdentityRoute, ...],
    ) -> tuple[BitMap, BitMap]:
        """Classify one bounded partition into definite and fallback routes."""
        self._load_principals(routes)
        static_selector_results: dict[
            tuple[str, bool, str],
            ConditionResult,
        ] = {}
        grouped: dict[
            tuple[str, str, str | None, str, str | None],
            list[tuple[int, _IdentityRoute]],
        ] = defaultdict(list)
        for route_id, route in enumerate(routes):
            grouped[
                (
                    route.principal_arn,
                    route.action,
                    route.evaluation_account_id,
                    route.evaluation_resource_type,
                    self._resource_tags.get(route.evaluation_arn),
                )
            ].append((route_id, route))

        definite_routes = BitMap()
        fallback_routes = BitMap()
        for (
            principal_arn,
            _,
            evaluation_account_id,
            evaluation_resource_type,
            resource_tags,
        ), indexed_routes in grouped.items():
            routes_in_group = [route for _, route in indexed_routes]
            first = routes_in_group[0]
            principal = self._principal_inputs[principal_arn]
            context_type = (
                _DeferredSyntheticSelectorContext
                if evaluation_resource_type == "eks:access-entry"
                else EvaluationContext
            )
            context = context_type.from_principal_values(
                principal_arn,
                principal.condition_values,
            )
            resource_organization = (
                self._account_context.get(evaluation_account_id)
                if evaluation_account_id is not None
                else None
            )
            context = context.model_copy(
                update={
                    "resource_account_id": evaluation_account_id,
                    "resource_org_id": (
                        resource_organization[0] if resource_organization else None
                    ),
                    "resource_org_paths": (
                        [resource_organization[1]]
                        if resource_organization and resource_organization[1]
                        else None
                    ),
                    "resource_tags": (
                        EvaluationContext._parse_tags(resource_tags)
                        if resource_tags is not None
                        else None
                    ),
                }
            )
            prepared = self._prepared_constraints(first)
            scopes = [(prepared.identity, True)]
            if prepared.has_boundary:
                scopes.append((prepared.boundary, True))
            if ":role/aws-service-role/" not in principal_arn:
                scopes.extend(
                    (scope.statements, True)
                    for scope in (*prepared.scp, *prepared.rcp)
                )

            universe = BitMap(range(len(routes_in_group)))
            definite = universe.copy()
            possible = universe.copy()
            route_ids_by_arn: dict[str, list[int]] = defaultdict(list)
            for local_id, route in enumerate(routes_in_group):
                route_ids_by_arn[route.evaluation_arn].append(local_id)

            for statements, require_allow in scopes:
                definite_allow = BitMap()
                conditional_allow = BitMap()
                definite_deny = BitMap()
                conditional_deny = BitMap()
                for constraint in statements:
                    statement = constraint.statement
                    variables_enabled = constraint.row.policy_version == "2012-10-17"
                    condition = statement.evaluate_conditions(
                        context,
                        variables_enabled=variables_enabled,
                    )
                    if condition == ConditionResult.FALSE:
                        continue
                    for evaluation_arn, local_ids in route_ids_by_arn.items():
                        if statement.has_resource_policy_variables:
                            selector, _ = statement.resource_match_details(
                                evaluation_arn,
                                context,
                                variables_enabled=variables_enabled,
                            )
                        else:
                            selector_key = (
                                constraint.row.statement_json,
                                variables_enabled,
                                evaluation_arn,
                            )
                            cached_selector = static_selector_results.get(selector_key)
                            if cached_selector is None:
                                selector, _ = statement.resource_match_details(
                                    evaluation_arn,
                                    variables_enabled=variables_enabled,
                                )
                                static_selector_results[selector_key] = selector
                            else:
                                selector = cached_selector
                        if selector == ConditionResult.FALSE:
                            continue
                        conditional = (
                            condition == ConditionResult.UNKNOWN
                            or selector == ConditionResult.UNKNOWN
                        )
                        if statement.is_deny:
                            plane = (
                                conditional_deny if conditional else definite_deny
                            )
                        elif statement.is_allow:
                            plane = (
                                conditional_allow if conditional else definite_allow
                            )
                        else:
                            continue
                        plane.update(local_ids)

                definite_scope = universe - definite_deny - conditional_deny
                possible_scope = universe - definite_deny
                if require_allow:
                    definite_scope &= definite_allow
                    possible_scope &= definite_allow | conditional_allow
                definite &= definite_scope
                possible &= possible_scope

            fallback = possible - definite
            for local_id in definite:
                definite_routes.add(indexed_routes[local_id][0])
            for local_id in fallback:
                fallback_routes.add(indexed_routes[local_id][0])

        return definite_routes, fallback_routes

    def evaluate_classified_routes(
        self,
        routes: tuple[_IdentityRoute, ...],
        definite_route_ids: BitMap,
        fallback_route_ids: BitMap,
    ) -> tuple[EvaluatedIdentityRoute, ...]:
        """Evaluate a persisted bounded outcome, retaining fallback evidence."""
        direct = tuple(
            EvaluatedIdentityRoute(
                principal_arn=route.principal_arn,
                principal_account_id=route.principal_account_id,
                action=route.action,
                evaluation_arn=route.evaluation_arn,
                evaluation_account_id=route.evaluation_account_id,
                evaluation_resource_type=route.evaluation_resource_type,
                output_arn=route.output_arn,
                output_account_id=route.output_account_id,
                output_resource_type=route.output_resource_type,
                resource_has_policy=route.resource_has_policy,
                condition_evidence=empty_condition_evidence(),
            )
            for route_id in definite_route_ids
            if (
                (route := routes[route_id]).action != "sts:AssumeRole"
                or route.principal_arn != route.output_arn
            )
        )
        fallback = tuple(routes[route_id] for route_id in fallback_route_ids)
        return (*direct, *self._allowed_routes(fallback))

    @staticmethod
    def consolidate_routes(
        routes: Collection[EvaluatedIdentityRoute],
    ) -> list[tuple]:
        """Normalize route decisions and combine alternative policy evidence."""
        permissions: dict[
            tuple[str, str, str, str, str | None, str],
            tuple[bool, ConditionEvidence, set[str]],
        ] = {}
        for route in routes:
            key = (
                route.principal_arn,
                route.principal_account_id,
                route.action,
                route.output_arn,
                route.output_account_id,
                route.output_resource_type,
            )
            existing = permissions.get(key)
            if existing is None:
                permissions[key] = (
                    route.resource_has_policy,
                    route.condition_evidence,
                    {route.condition_evidence.to_json()},
                )
            else:
                evidence_key = route.condition_evidence.to_json()
                permissions[key] = (
                    existing[0] or route.resource_has_policy,
                    (
                        existing[1].alternative(route.condition_evidence)
                        if evidence_key not in existing[2]
                        else existing[1]
                    ),
                    existing[2] | {evidence_key},
                )

        return [
            (*key, resource_has_policy, evidence.to_json())
            for key, (resource_has_policy, evidence, _) in permissions.items()
        ]

    def evaluated_routes(
        self,
        *,
        output_arn: str | None = None,
        principal_arn: str | None = None,
        principal_account_id: str | None = None,
        output_account_id: str | None = None,
        evaluation_owner: str | None = None,
        output_resource_type: str | None = None,
        actions: Collection[str] | None = None,
        same_account: bool = False,
    ) -> tuple[EvaluatedIdentityRoute, ...]:
        """Evaluate routes while retaining their policy-matching ARN."""
        return self._allowed_routes(
            self._candidate_routes(
                output_arn=output_arn,
                principal_arn=principal_arn,
                principal_account_id=principal_account_id,
                output_account_id=output_account_id,
                evaluation_owner=evaluation_owner,
                output_resource_type=output_resource_type,
                actions=actions,
                same_account=same_account,
            )
        )

    def permissions(
        self,
        *,
        output_arn: str | None = None,
        principal_arn: str | None = None,
        principal_account_id: str | None = None,
        output_account_id: str | None = None,
        evaluation_owner: str | None = None,
        output_resource_type: str | None = None,
        actions: Collection[str] | None = None,
        same_account: bool = False,
    ) -> list[tuple]:
        """Evaluate and return normalized permission lookup rows."""
        return self.consolidate_routes(
            self.evaluated_routes(
                output_arn=output_arn,
                principal_arn=principal_arn,
                principal_account_id=principal_account_id,
                output_account_id=output_account_id,
                evaluation_owner=evaluation_owner,
                output_resource_type=output_resource_type,
                actions=actions,
                same_account=same_account,
            )
        )

    def account_permission_rows(
        self,
        account_id: str,
    ) -> AccountIdentityPermissionRows:
        """Evaluate the five account permission families in two shared passes."""
        identity_final_actions = frozenset(
            action
            for action, owner in ACTION_TO_EVALUATION_OWNER.items()
            if owner.value == "identity_final"
        )
        principal_actions = identity_final_actions | PRINCIPAL_EVALUATION_ACTIONS
        resource_actions = frozenset(
            action
            for action, owner in ACTION_TO_EVALUATION_OWNER.items()
            if owner.value == "resource_model"
        ) | EC2_VOLUME_SWAP_ACTIONS
        if self.lookup._has_identity_route_outcomes():
            evaluated_by_key: dict[tuple, EvaluatedIdentityRoute] = {}
            for route in chain(
                self._evaluated_partition_routes(
                    principal_account_id=account_id,
                    actions=principal_actions,
                ),
                self._evaluated_partition_routes(
                    output_account_id=account_id,
                    actions=resource_actions,
                ),
            ):
                key = (
                    route.principal_arn,
                    route.principal_account_id,
                    route.action,
                    route.evaluation_arn,
                    route.evaluation_account_id,
                    route.evaluation_resource_type,
                    route.output_arn,
                    route.output_account_id,
                    route.output_resource_type,
                    route.resource_has_policy,
                    route.condition_evidence.to_json(),
                )
                evaluated_by_key.setdefault(key, route)
            evaluated = tuple(evaluated_by_key.values())
        else:
            principal_routes = self._candidate_routes(
                principal_account_id=account_id,
                actions=principal_actions,
            )
            resource_routes = self._candidate_routes(
                output_account_id=account_id,
                actions=resource_actions,
            )
            candidates = tuple(
                dict.fromkeys(chain(principal_routes, resource_routes))
            )
            evaluated = self._allowed_routes(candidates)

        identity_final = []
        principal = []
        eks = []
        role = []
        kms = []
        lambda_ = []
        ec2 = []
        ssm = []
        s3 = []
        for route in evaluated:
            owner = ACTION_TO_EVALUATION_OWNER.get(route.action)
            same_account = (
                route.output_account_id is None
                or route.principal_account_id == route.output_account_id
            )
            if (
                route.principal_account_id == account_id
                and route.action in identity_final_actions
                and same_account
            ):
                identity_final.append(route)
            if (
                route.principal_account_id == account_id
                and route.action in PRINCIPAL_EVALUATION_ACTIONS
            ):
                principal.append(route)
            if (
                route.principal_account_id == account_id
                and route.action in EKS_COMPOSITION_ACTIONS
            ):
                eks.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "iam:role"
                and owner is not None
                and owner.value == "resource_model"
            ):
                role.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "kms:key"
                and owner is not None
                and owner.value == "resource_model"
            ):
                kms.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "lambda:function"
                and owner is not None
                and owner.value == "resource_model"
            ):
                lambda_.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "ec2:instance"
                and (
                    route.action in EC2_VOLUME_SWAP_ACTIONS
                    or owner is not None
                    and owner.value == "resource_model"
                )
            ):
                ec2.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "ssm:parameter"
                and owner is not None
                and owner.value == "resource_model"
            ):
                ssm.append(route)
            if (
                route.output_account_id == account_id
                and route.output_resource_type == "s3:bucket"
                and owner is not None
                and owner.value == "resource_model"
            ):
                s3.append(route)

        return AccountIdentityPermissionRows(
            identity_final=tuple(
                sorted(
                    self.consolidate_routes(identity_final),
                    key=lambda row: (row[0], row[5], row[3], row[2]),
                )
            ),
            principal=tuple(
                sorted(
                    self.consolidate_routes(principal),
                    key=lambda row: (row[0], row[5], row[3], row[2]),
                )
            ),
            eks=tuple(
                sorted(
                    self.consolidate_routes(eks),
                    key=lambda row: (row[0], row[3], row[2]),
                )
            ),
            role=tuple(
                sorted(
                    self.consolidate_routes(role),
                    key=lambda row: (row[3], row[2], row[0]),
                )
            ),
            kms=tuple(
                sorted(
                    self.consolidate_routes(kms),
                    key=lambda row: (row[3], row[2], row[0]),
                )
            ),
            lambda_=tuple(
                sorted(
                    self.consolidate_routes(lambda_),
                    key=lambda row: (row[3], row[2], row[0]),
                )
            ),
            ec2=tuple(
                sorted(
                    self.consolidate_routes(ec2),
                    key=lambda row: (row[3], row[2], row[0]),
                )
            ),
            ssm=tuple(
                sorted(
                    self.consolidate_routes(ssm),
                    key=lambda row: (row[3], row[2], row[0]),
                )
            ),
            s3=self._s3_candidate_rows(s3),
        )

    @staticmethod
    def _s3_candidate_rows(
        routes: Collection[EvaluatedIdentityRoute],
    ) -> tuple[S3PermissionCandidateRow, ...]:
        """Preserve policy-matching ARNs while consolidating S3 identity routes."""
        grouped: dict[
            tuple[str, str, str, str, str, str, str],
            tuple[bool, ConditionEvidence],
        ] = {}
        for route in routes:
            if route.output_account_id is None:
                continue
            key = (
                route.principal_arn,
                route.principal_account_id,
                route.action,
                route.output_arn,
                route.output_account_id,
                route.output_resource_type,
                route.evaluation_arn,
            )
            existing = grouped.get(key)
            grouped[key] = (
                route.resource_has_policy or bool(existing and existing[0]),
                (
                    existing[1].alternative(route.condition_evidence)
                    if existing is not None
                    else route.condition_evidence
                ),
            )

        candidates = []
        for key, (resource_has_policy, evidence) in grouped.items():
            conditions = evidence.to_json()
            candidates.append(
                S3PermissionCandidateRow(
                    principal_arn=key[0],
                    principal_account_id=key[1],
                    action=key[2],
                    resource_arn=key[3],
                    resource_account_id=key[4],
                    resource_type=key[5],
                    authorization_source="identity",
                    statement_id=None,
                    condition=None,
                    boundary_mode=None,
                    conditions=conditions,
                    evaluation_arn=key[6],
                    policy_resource_arn=key[3].split("/", 1)[0],
                    resource_has_policy=resource_has_policy,
                    contains_policy_variables="${" in conditions,
                    requires_resource_context=(
                        "resourcetag/" in conditions.lower()
                    ),
                    requires_condition_evaluation=bool(evidence),
                )
            )
        return tuple(
            sorted(
                candidates,
                key=lambda row: (
                    row.resource_arn,
                    row.action,
                    row.principal_arn,
                ),
            )
        )

    def _evaluated_partition_routes(
        self,
        *,
        principal_account_id: str | None = None,
        output_account_id: str | None = None,
        actions: Collection[str],
    ) -> Iterator[EvaluatedIdentityRoute]:
        """Stream persisted outcomes through one simple filtered query."""
        filters = []
        parameters: list[object] = []
        if principal_account_id is not None:
            filters.append(
                "(list_contains(principal_account_ids, ?) "
                "OR list_contains(broad_principal_account_ids, ?))"
            )
            parameters.extend((principal_account_id, principal_account_id))
        if output_account_id is not None:
            filters.append("list_contains(output_account_ids, ?)")
            parameters.append(output_account_id)
        filters.append("list_has_any(actions, ?)")
        parameters.append(list(actions))
        partitions = self.lookup._find_all_objects(
            f"""SELECT
                evaluation_account_id,
                resource_org_id,
                resource_org_path,
                action_dimensions,
                principals,
                evaluation_targets,
                output_resources,
                route_bitmap_codec,
                route_bitmap_version,
                route_dimensions,
                principal_route_maps,
                broad_route_action_ids,
                broad_route_evaluation_target_ids,
                broad_route_output_resource_ids,
                broad_route_flags,
                outcome_route_count,
                definite_route_ids,
                fallback_route_ids
            FROM {self.lookup.schema}.identity_route_partitions
            WHERE {' AND '.join(filters)}""",
            parameters,
        )
        for partition in partitions:
            route_values = partition[:15]
            route_count, definite_payload, fallback_payload = partition[15:]
            routes = self._candidate_routes(partitions=(route_values,))
            if len(routes) != route_count:
                raise RuntimeError(
                    "Persisted route outcome cardinality does not match its partition"
                )
            definite, fallback = deserialize_route_outcomes(
                route_values[7],
                route_values[8],
                route_count,
                definite_payload,
                fallback_payload,
            )
            for route in self.evaluate_classified_routes(
                routes,
                definite,
                fallback,
            ):
                if (
                    principal_account_id is not None
                    and route.principal_account_id != principal_account_id
                ):
                    continue
                if (
                    output_account_id is not None
                    and route.output_account_id != output_account_id
                ):
                    continue
                if route.action not in actions:
                    continue
                yield route

    def iter_permissions(
        self,
        *,
        output_arn: str | None = None,
        principal_arn: str | None = None,
        principal_account_id: str | None = None,
        output_account_id: str | None = None,
        evaluation_owner: str | None = None,
        output_resource_type: str | None = None,
        actions: Collection[str] | None = None,
        same_account: bool = False,
    ) -> Iterator[tuple]:
        """Yield evaluated rows in stable account-dispatch order."""
        rows = self.permissions(
            output_arn=output_arn,
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            output_account_id=output_account_id,
            evaluation_owner=evaluation_owner,
            output_resource_type=output_resource_type,
            actions=actions,
            same_account=same_account,
        )
        yield from sorted(
            rows,
            key=lambda row: (row[0], row[5], row[3], row[2]),
        )
