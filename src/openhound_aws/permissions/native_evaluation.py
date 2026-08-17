"""Conversion-time evaluation of pre-resolved native policy batches."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain
from typing import Any

from openhound_aws.native_policy_evaluator import (  # type: ignore[import-untyped]
    ALLOWED,
    CONDITIONAL,
    NO_PROGRAM,
    NativeEvaluator,
)
from openhound_aws.permissions.catalog import ACTION_TO_EVALUATION_OWNER
from openhound_aws.permissions.constraints import (
    PreparedConstraintStatement,
    evaluate_identity_request_constraints,
    prepare_constraint_statements,
    prepare_principal_constraints,
)
from openhound_aws.permissions.conversion_evaluation import (
    AccountIdentityPermissionRows,
    ConversionIdentityEvaluator,
    EvaluatedIdentityRoute,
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
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    PermissionRequest,
)
from openhound_aws.statements import EvaluationContext


@dataclass(frozen=True, slots=True)
class _PrincipalProgram:
    principal_arn: str
    principal_account_id: str
    context: EvaluationContext
    has_boundary: bool
    statements: tuple[PreparedConstraintStatement, ...]


@dataclass(frozen=True, slots=True)
class _OrganizationProgram:
    scopes: tuple[str, ...]
    statements: tuple[PreparedConstraintStatement, ...]


@dataclass(frozen=True, slots=True)
class _ResourceProgram:
    arn: str
    account_id: str | None
    resource_type: str
    context: EvaluationContext


def _first(values: dict[str, list[str] | None], key: str) -> str | None:
    selected = values.get(key)
    return selected[0] if selected else None


def _context(payload: dict[str, Any]) -> EvaluationContext:
    values = payload.get("values") or {}
    return EvaluationContext(
        principal_arn=values.get("aws:principalarn"),
        principal_account_id=_first(values, "aws:principalaccount"),
        principal_org_id=_first(values, "aws:principalorgid"),
        principal_org_paths=values.get("aws:principalorgpaths"),
        principal_type=_first(values, "aws:principaltype"),
        user_id=_first(values, "aws:userid"),
        username=_first(values, "aws:username"),
        resource_account_id=_first(values, "aws:resourceaccount"),
        resource_org_id=_first(values, "aws:resourceorgid"),
        resource_org_paths=values.get("aws:resourceorgpaths"),
        principal_tags=(
            payload.get("principal_tags") or {}
            if payload.get("principal_tags_known")
            else None
        ),
        resource_tags=(
            payload.get("resource_tags") or {}
            if payload.get("resource_tags_known")
            else None
        ),
    )


def _statement_rows(
    statements: list[dict[str, Any]],
) -> tuple[ConstraintPolicyStatementRow, ...]:
    rows = []
    for statement in statements:
        statement_document = statement["statement"]
        rows.append(
            ConstraintPolicyStatementRow(
                statement_id=statement["statement_id"],
                evaluation_type=statement["evaluation_type"],
                evaluation_scope=statement["evaluation_scope"],
                policy_identifier=statement["policy_identifier"],
                statement_json=json.dumps(statement_document, separators=(",", ":")),
                condition=(
                    json.dumps(
                        statement_document["Condition"],
                        separators=(",", ":"),
                    )
                    if statement_document.get("Condition")
                    else None
                ),
                policy_version=statement.get("policy_version"),
            )
        )
    return tuple(rows)


def _principal_program(program: str) -> _PrincipalProgram:
    payload = json.loads(program)
    context = _context(payload["context"])
    return _PrincipalProgram(
        principal_arn=payload["principal_arn"],
        principal_account_id=context.principal_account_id or "",
        context=context,
        has_boundary=payload["has_boundary"],
        statements=prepare_constraint_statements(
            _statement_rows([*payload["identity"], *payload["boundary"]])
        ),
    )


def _organization_program(program: str) -> _OrganizationProgram:
    payload = json.loads(program)
    return _OrganizationProgram(
        scopes=tuple(payload["scopes"]),
        statements=prepare_constraint_statements(
            _statement_rows(payload["statements"])
        ),
    )


def _resource_program(program: str) -> _ResourceProgram:
    payload = json.loads(program)
    return _ResourceProgram(
        arn=payload["arn"],
        account_id=payload.get("account_id"),
        resource_type=payload["resource_type"],
        context=_context(payload["context"]),
    )


def _merge_context(
    principal: EvaluationContext,
    resource: EvaluationContext,
) -> EvaluationContext:
    return principal.model_copy(
        update={
            "resource_account_id": resource.resource_account_id,
            "resource_org_id": resource.resource_org_id,
            "resource_org_paths": resource.resource_org_paths,
            "resource_tags": resource.resource_tags,
        }
    )


def _fallback_condition(
    principal: _PrincipalProgram,
    resource: _ResourceProgram,
    organization_programs: tuple[_OrganizationProgram, ...],
    *,
    action: str,
    scp_program_id: int,
    rcp_program_id: int,
) -> ConditionEvidence | None:
    scp = (
        organization_programs[scp_program_id]
        if scp_program_id != NO_PROGRAM
        else None
    )
    rcp = (
        organization_programs[rcp_program_id]
        if rcp_program_id != NO_PROGRAM
        else None
    )
    prepared = prepare_principal_constraints(
        action,
        principal.statements,
        has_boundary=principal.has_boundary,
        scp_statements=scp.statements if scp else (),
        scp_scopes=scp.scopes if scp else (),
        rcp_statements=rcp.statements if rcp else (),
        rcp_scopes=rcp.scopes if rcp else (),
    )
    decision = evaluate_identity_request_constraints(
        object(),  # type: ignore[arg-type]
        PermissionRequest(
            principal_arn=principal.principal_arn,
            principal_account_id=principal.principal_account_id,
            action=action,
            resource_arn=resource.arn,
            resource_account_id=resource.account_id,
        ),
        context=_merge_context(principal.context, resource.context),
        prepared=prepared,
    )
    return decision.condition_evidence if decision.allowed else None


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


def _account_rows(
    account_id: str,
    evaluated: list[EvaluatedIdentityRoute],
) -> AccountIdentityPermissionRows:
    identity_final_actions = frozenset(
        action
        for action, owner in ACTION_TO_EVALUATION_OWNER.items()
        if owner.value == "identity_final"
    )
    groups: dict[str, list[EvaluatedIdentityRoute]] = {
        "identity_final": [],
        "principal": [],
        "eks": [],
        "role": [],
        "kms": [],
        "lambda": [],
        "ec2": [],
        "ssm": [],
        "s3": [],
    }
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
            groups["identity_final"].append(route)
        if (
            route.principal_account_id == account_id
            and route.action in PRINCIPAL_EVALUATION_ACTIONS
        ):
            groups["principal"].append(route)
        if (
            route.principal_account_id == account_id
            and route.action in EKS_COMPOSITION_ACTIONS
        ):
            groups["eks"].append(route)
        if owner is None or owner.value != "resource_model":
            continue
        if route.output_account_id != account_id:
            continue
        if route.output_resource_type == "iam:role":
            groups["role"].append(route)
        elif route.output_resource_type == "kms:key":
            groups["kms"].append(route)
        elif route.output_resource_type == "lambda:function":
            groups["lambda"].append(route)
        elif route.output_resource_type == "ssm:parameter":
            groups["ssm"].append(route)
        elif route.output_resource_type == "s3:bucket":
            groups["s3"].append(route)
        elif route.output_resource_type == "ec2:instance":
            groups["ec2"].append(route)
    for route in evaluated:
        if (
            route.output_account_id == account_id
            and route.output_resource_type == "ec2:instance"
            and route.action in EC2_VOLUME_SWAP_ACTIONS
            and route not in groups["ec2"]
        ):
            groups["ec2"].append(route)

    consolidate = ConversionIdentityEvaluator.consolidate_routes
    def by_principal(row: tuple) -> tuple:
        return row[0], row[5], row[3], row[2]

    def by_resource(row: tuple) -> tuple:
        return row[3], row[2], row[0]

    return AccountIdentityPermissionRows(
        identity_final=tuple(sorted(consolidate(groups["identity_final"]), key=by_principal)),
        principal=tuple(sorted(consolidate(groups["principal"]), key=by_principal)),
        eks=tuple(
            sorted(consolidate(groups["eks"]), key=lambda row: (row[0], row[3], row[2]))
        ),
        role=tuple(sorted(consolidate(groups["role"]), key=by_resource)),
        kms=tuple(sorted(consolidate(groups["kms"]), key=by_resource)),
        lambda_=tuple(sorted(consolidate(groups["lambda"]), key=by_resource)),
        ec2=tuple(sorted(consolidate(groups["ec2"]), key=by_resource)),
        ssm=tuple(sorted(consolidate(groups["ssm"]), key=by_resource)),
        s3=ConversionIdentityEvaluator._s3_candidate_rows(groups["s3"]),
        all=tuple(sorted(consolidate(evaluated), key=by_principal)),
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
    evaluated: list[EvaluatedIdentityRoute] = []

    for row in chain((first,), rows):
        resource_json = list(row[4] or ())
        resource_programs = tuple(_resource_program(item) for item in resource_json)
        requests = tuple(row[5] or ())
        if not requests:
            continue
        principal_ids = [request["principal_id"] for request in requests]
        actions = [request["action"] for request in requests]
        resource_ids = [request["resource_id"] for request in requests]
        scp_ids = [request["scp_program_id"] for request in requests]
        rcp_ids = [request["rcp_program_id"] for request in requests]
        states = evaluator.evaluate_resource_batch_actions(
            resource_json,
            principal_ids,
            actions,
            resource_ids,
            scp_ids,
            rcp_ids,
        )
        for request, state in zip(requests, states, strict=True):
            if state not in (ALLOWED, CONDITIONAL):
                continue
            principal = principal_programs[request["principal_id"]]
            resource = resource_programs[request["resource_id"]]
            evidence = empty_condition_evidence()
            if state == CONDITIONAL:
                fallback = _fallback_condition(
                    principal,
                    resource,
                    organization_programs,
                    action=request["action"],
                    scp_program_id=request["scp_program_id"],
                    rcp_program_id=request["rcp_program_id"],
                )
                if fallback is None:
                    continue
                evidence = fallback
            if (
                request["action"] == "sts:AssumeRole"
                and principal.principal_arn == request["output_arn"]
            ):
                continue
            evaluated.append(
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
    return _account_rows(account_id, evaluated)
