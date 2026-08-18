"""Conversion-time evaluation of pre-resolved native policy batches."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain
from typing import Any, Literal

from dlt.common import json

from openhound_aws.native_policy_evaluator import (  # type: ignore[import-untyped]
    ALLOWED,
    BOUNDARY_EVIDENCE,
    CONDITIONAL,
    IDENTITY_EVIDENCE,
    NO_PROGRAM,
    RCP_EVIDENCE,
    SCP_EVIDENCE,
    NativeEvaluator,
)
from openhound_aws.permissions.catalog import ACTION_TO_EVALUATION_OWNER
from openhound_aws.permissions.ec2_permissions import EC2_VOLUME_SWAP_ACTIONS
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    empty_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.types import (
    AccountIdentityPermissionRows,
    EvaluatedIdentityRoute,
    S3PermissionCandidateRow,
)


@dataclass(frozen=True, slots=True)
class _PrincipalProgram:
    principal_arn: str
    principal_account_id: str
    identity: tuple[dict[str, Any], ...]
    boundary: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class _OrganizationProgram:
    statement_payloads: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class _ResourceProgram:
    arn: str
    account_id: str | None
    resource_type: str


@dataclass(slots=True)
class _ConsolidatedPermission:
    resource_has_policy: bool
    evidence: ConditionEvidence
    evidence_keys: set[str] | None


@dataclass(slots=True)
class _S3Permission:
    resource_has_policy: bool
    evidence: ConditionEvidence


def _first(values: dict[str, list[str] | None], key: str) -> str | None:
    selected = values.get(key)
    return selected[0] if selected else None


def _principal_program(program: str) -> _PrincipalProgram:
    payload = json.loads(program)
    values = (payload.get("context") or {}).get("values") or {}
    return _PrincipalProgram(
        principal_arn=payload["principal_arn"],
        principal_account_id=_first(values, "aws:principalaccount") or "",
        identity=tuple(payload["identity"]),
        boundary=tuple(payload["boundary"]),
    )


def _organization_program(program: str) -> _OrganizationProgram:
    payload = json.loads(program)
    return _OrganizationProgram(
        statement_payloads=tuple(payload["statements"]),
    )


def _resource_program(program: str) -> _ResourceProgram:
    payload = json.loads(program)
    return _ResourceProgram(
        arn=payload["arn"],
        account_id=payload.get("account_id"),
        resource_type=payload["resource_type"],
    )


_EvidenceReference = tuple[int, int, bool]
_ScopeEvidence = tuple[list[_EvidenceReference], list[_EvidenceReference]]
_EvidenceTraceKey = tuple[
    tuple[tuple[_EvidenceReference, ...], tuple[_EvidenceReference, ...]], ...
]


def _evidence_trace_key(scopes: list[_ScopeEvidence]) -> _EvidenceTraceKey:
    return tuple(
        (tuple(required), tuple(alternatives))
        for required, alternatives in scopes
    )


def _evidence_statement(
    principal: _PrincipalProgram,
    organization_programs: tuple[_OrganizationProgram, ...],
    resource: _ResourceProgram,
    *,
    scp_program_id: int,
    rcp_program_id: int,
    reference: _EvidenceReference,
) -> ConditionEvidence:
    source, statement_index, selector_unknown = reference
    if source == IDENTITY_EVIDENCE:
        payload = principal.identity[statement_index]
    elif source == BOUNDARY_EVIDENCE:
        payload = principal.boundary[statement_index]
    elif source == SCP_EVIDENCE and scp_program_id != NO_PROGRAM:
        payload = organization_programs[scp_program_id].statement_payloads[
            statement_index
        ]
    elif source == RCP_EVIDENCE and rcp_program_id != NO_PROGRAM:
        payload = organization_programs[rcp_program_id].statement_payloads[
            statement_index
        ]
    else:
        raise RuntimeError(f"invalid native evidence source {source}")

    statement = payload["statement"]
    effect: Literal["Allow", "Deny"] = (
        "Deny"
        if str(statement.get("Effect", "")).casefold() == "deny"
        else "Allow"
    )
    return ConditionEvidence.from_scope(
        evaluation_type=payload["evaluation_type"],
        evaluation_scope=payload["evaluation_scope"],
        statement_id=payload["statement_id"],
        policy_identifier=payload["policy_identifier"],
        condition=statement.get("Condition") or None,
        resource=statement.get("Resource") if selector_unknown else None,
        not_resource=(
            statement.get("NotResource") if selector_unknown else None
        ),
        evaluation_resource_arn=resource.arn if selector_unknown else None,
        policy_version=payload.get("policy_version"),
        effect=effect,
    )


def _native_condition_evidence(
    principal: _PrincipalProgram,
    organization_programs: tuple[_OrganizationProgram, ...],
    resource: _ResourceProgram,
    scopes: list[_ScopeEvidence],
    *,
    scp_program_id: int,
    rcp_program_id: int,
) -> ConditionEvidence:
    """Build graph evidence from the sparse decisions already made in Rust."""
    evidence = empty_condition_evidence()
    for required, alternatives in scopes:
        scope_evidence = require_condition_evidence(
            _evidence_statement(
                principal,
                organization_programs,
                resource,
                scp_program_id=scp_program_id,
                rcp_program_id=rcp_program_id,
                reference=reference,
            )
            for reference in required
        )
        if alternatives:
            scope_evidence = scope_evidence.require(
                alternative_condition_evidence(
                    _evidence_statement(
                        principal,
                        organization_programs,
                        resource,
                        scp_program_id=scp_program_id,
                        rcp_program_id=rcp_program_id,
                        reference=reference,
                    )
                    for reference in alternatives
                )
            )
        evidence = evidence.require(scope_evidence)
    if not evidence:
        raise RuntimeError("native conditional result is missing evidence")
    return evidence


def _empty_account_rows() -> AccountIdentityPermissionRows:
    return AccountIdentityPermissionRows(
        identity_final=(),
        principal=(),
        eks=(),
        role=(),
        kms=(),
        lambda_=(),
        ec2=(),
        ssm=(),
        s3=(),
        all=(),
    )


class _AccountRouteAccumulator:
    """Consolidate streamed native routes without retaining account-wide objects."""

    def __init__(self, account_id: str) -> None:
        self.account_id = account_id
        self.permissions: dict[tuple, _ConsolidatedPermission] = {}
        self.s3_permissions: dict[tuple, _S3Permission] = {}

    def add(self, route: EvaluatedIdentityRoute) -> None:
        key = (
            route.principal_arn,
            route.principal_account_id,
            route.action,
            route.output_arn,
            route.output_account_id,
            route.output_resource_type,
        )
        existing = self.permissions.get(key)
        if existing is None:
            self.permissions[key] = _ConsolidatedPermission(
                resource_has_policy=route.resource_has_policy,
                evidence=route.condition_evidence,
                evidence_keys=(
                    {route.condition_evidence.to_json()}
                    if route.condition_evidence
                    else None
                ),
            )
        else:
            existing.resource_has_policy |= route.resource_has_policy
            if not route.condition_evidence:
                existing.evidence = empty_condition_evidence()
                existing.evidence_keys = None
            elif existing.evidence_keys is not None:
                evidence_key = route.condition_evidence.to_json()
                if evidence_key not in existing.evidence_keys:
                    existing.evidence = existing.evidence.alternative(
                        route.condition_evidence
                    )
                    existing.evidence_keys.add(evidence_key)

        owner = ACTION_TO_EVALUATION_OWNER.get(route.action)
        if (
            route.output_account_id != self.account_id
            or route.output_resource_type != "s3:bucket"
            or owner is None
            or owner.value != "resource_model"
        ):
            return
        s3_key = (*key, route.evaluation_arn)
        existing_s3 = self.s3_permissions.get(s3_key)
        if existing_s3 is None:
            self.s3_permissions[s3_key] = _S3Permission(
                resource_has_policy=route.resource_has_policy,
                evidence=route.condition_evidence,
            )
        else:
            existing_s3.resource_has_policy |= route.resource_has_policy
            existing_s3.evidence = existing_s3.evidence.alternative(
                route.condition_evidence
            )

    def permission_rows(self) -> list[tuple]:
        return [
            (*key, value.resource_has_policy, value.evidence.to_json())
            for key, value in self.permissions.items()
        ]

    def s3_rows(self) -> tuple[S3PermissionCandidateRow, ...]:
        candidates = []
        for key, value in self.s3_permissions.items():
            conditions = value.evidence.to_json()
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
                    resource_has_policy=value.resource_has_policy,
                    contains_policy_variables="${" in conditions,
                    requires_resource_context=(
                        "resourcetag/" in conditions.lower()
                    ),
                    requires_condition_evaluation=bool(value.evidence),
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


def _account_rows(
    account_id: str,
    accumulator: _AccountRouteAccumulator,
) -> AccountIdentityPermissionRows:
    identity_final_actions = frozenset(
        action
        for action, owner in ACTION_TO_EVALUATION_OWNER.items()
        if owner.value == "identity_final"
    )

    def by_principal(row: tuple) -> tuple:
        return row[0], row[5], row[3], row[2]

    def by_resource(row: tuple) -> tuple:
        return row[3], row[2], row[0]

    def is_resource_model(row: tuple) -> bool:
        owner = ACTION_TO_EVALUATION_OWNER.get(row[2])
        return owner is not None and owner.value == "resource_model"

    all_rows = tuple(sorted(accumulator.permission_rows(), key=by_principal))

    return AccountIdentityPermissionRows(
        identity_final=tuple(
            row
            for row in all_rows
            if row[1] == account_id
            and row[2] in identity_final_actions
            and (row[4] is None or row[1] == row[4])
        ),
        principal=tuple(
            row
            for row in all_rows
            if row[1] == account_id and row[2] in PRINCIPAL_EVALUATION_ACTIONS
        ),
        eks=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[1] == account_id and row[2] in EKS_COMPOSITION_ACTIONS
                ),
                key=lambda row: (row[0], row[3], row[2]),
            )
        ),
        role=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[4] == account_id
                    and row[5] == "iam:role"
                    and is_resource_model(row)
                ),
                key=by_resource,
            )
        ),
        kms=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[4] == account_id
                    and row[5] == "kms:key"
                    and is_resource_model(row)
                ),
                key=by_resource,
            )
        ),
        lambda_=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[4] == account_id
                    and row[5] == "lambda:function"
                    and is_resource_model(row)
                ),
                key=by_resource,
            )
        ),
        ec2=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[4] == account_id
                    and row[5] == "ec2:instance"
                    and (
                        row[2] in EC2_VOLUME_SWAP_ACTIONS
                        or is_resource_model(row)
                    )
                ),
                key=by_resource,
            )
        ),
        ssm=tuple(
            sorted(
                (
                    row
                    for row in all_rows
                    if row[4] == account_id
                    and row[5] == "ssm:parameter"
                    and is_resource_model(row)
                ),
                key=by_resource,
            )
        ),
        s3=accumulator.s3_rows(),
        all=all_rows,
    )


def evaluate_native_account_batches(
    account_id: str,
    batch_rows: Iterable[tuple[Any, ...]],
) -> AccountIdentityPermissionRows:
    """Evaluate one account from one join-free scan of bounded batch rows."""
    rows = iter(batch_rows)
    first = next(rows, None)
    if first is None:
        return _empty_account_rows()
    if first[2] is None:
        raise RuntimeError("native conversion batches are missing their account header")

    principal_json = list(first[2])
    organization_json = list(first[3] or ())
    evaluator = NativeEvaluator(principal_json, organization_json)
    principal_programs = tuple(_principal_program(item) for item in principal_json)
    organization_programs = tuple(
        _organization_program(item) for item in organization_json
    )
    accumulator = _AccountRouteAccumulator(account_id)
    evidence_cache: dict[tuple[Any, ...], ConditionEvidence] = {}

    for row in chain((first,), rows):
        resource_json = list(row[4] or ())
        resource_programs = tuple(_resource_program(item) for item in resource_json)
        requests = row[5] or ()
        if not requests:
            continue
        principal_ids = [request["principal_id"] for request in requests]
        actions = [request["action"] for request in requests]
        resource_ids = [request["resource_id"] for request in requests]
        scp_ids = [request["scp_program_id"] for request in requests]
        rcp_ids = [request["rcp_program_id"] for request in requests]
        states, conditional_evidence = evaluator.evaluate_resource_batch_actions(
            resource_json,
            principal_ids,
            actions,
            resource_ids,
            scp_ids,
            rcp_ids,
        )
        evidence_by_request = dict(conditional_evidence)
        for request_index, (request, state) in enumerate(
            zip(requests, states, strict=True)
        ):
            if state not in (ALLOWED, CONDITIONAL):
                continue
            principal = principal_programs[request["principal_id"]]
            resource = resource_programs[request["resource_id"]]
            evidence = empty_condition_evidence()
            if state == CONDITIONAL:
                scopes = evidence_by_request[request_index]
                evidence_key = (
                    request["principal_id"],
                    resource.arn,
                    request["scp_program_id"],
                    request["rcp_program_id"],
                    _evidence_trace_key(scopes),
                )
                cached_evidence = evidence_cache.get(evidence_key)
                if cached_evidence is None:
                    cached_evidence = _native_condition_evidence(
                        principal,
                        organization_programs,
                        resource,
                        scopes,
                        scp_program_id=request["scp_program_id"],
                        rcp_program_id=request["rcp_program_id"],
                    )
                    evidence_cache[evidence_key] = cached_evidence
                evidence = cached_evidence
            if (
                request["action"] == "sts:AssumeRole"
                and principal.principal_arn == request["output_arn"]
            ):
                continue
            accumulator.add(
                EvaluatedIdentityRoute(
                    principal_arn=principal.principal_arn,
                    principal_account_id=principal.principal_account_id,
                    action=request["action"],
                    evaluation_arn=resource.arn,
                    evaluation_account_id=resource.account_id,
                    evaluation_resource_type=resource.resource_type,
                    output_arn=request["output_arn"],
                    output_account_id=request["output_account_id"],
                    output_resource_type=request["output_resource_type"],
                    resource_has_policy=request["resource_has_policy"],
                    condition_evidence=evidence,
                )
            )
    return _account_rows(account_id, accumulator)
