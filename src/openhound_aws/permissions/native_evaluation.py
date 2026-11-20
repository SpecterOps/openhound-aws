"""Conversion-time evaluation of pre-resolved native policy batches."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import chain, groupby, islice, zip_longest
from pathlib import Path
from sys import getsizeof
from tempfile import TemporaryDirectory
from typing import Any, Literal, overload
from uuid import uuid4
from weakref import finalize

import duckdb

# PyArrow ships without py.typed; exempt only its import.
import pyarrow as pa  # type: ignore[import-untyped]
from dlt.common import json

from openhound_aws.native_policy_evaluator import (  # type: ignore[import-untyped]
    ALLOWED,
    BOUNDARY_EVIDENCE,
    CONDITIONAL,
    IDENTITY_EVIDENCE,
    NO_PROGRAM,
    RCP_EVIDENCE,
    RESOURCE_EVIDENCE,
    SCP_EVIDENCE,
    SOURCE_EVIDENCE,
    NativeEvaluator,
)
from openhound_aws.permissions.catalog import ACTION_TO_PROJECTION
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    empty_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.types import (
    AccountPermissionRows,
    EvaluatedIdentityRoute,
    S3PermissionCandidateRow,
)
from openhound_aws.preproc_compat import configure_preprocessing_memory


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
    resource_policies: tuple[dict[str, Any], ...]
    authorization_sources: tuple[dict[str, Any], ...]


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
        resource_policies=tuple(payload.get("resource_policies") or ()),
        authorization_sources=tuple(payload.get("authorization_sources") or ()),
    )


_EvidenceReference = tuple[int, int, bool, bool]
_ScopeEvidence = tuple[list[_EvidenceReference], list[_EvidenceReference]]
_EvidenceTraceKey = tuple[
    tuple[tuple[_EvidenceReference, ...], tuple[_EvidenceReference, ...]], ...
]


def _evidence_trace_key(scopes: list[_ScopeEvidence]) -> _EvidenceTraceKey:
    return tuple(
        (tuple(required), tuple(alternatives)) for required, alternatives in scopes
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
    source, statement_index, selector_unknown, condition_resolved = reference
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
    elif source == RESOURCE_EVIDENCE:
        payload = resource.resource_policies[statement_index]
    elif source == SOURCE_EVIDENCE:
        payload = resource.authorization_sources[statement_index]
    else:
        raise RuntimeError(f"invalid native evidence source {source}")

    statement = payload["statement"]
    policy_identifier = payload["policy_identifier"]
    policy_version = payload.get("policy_version")
    if source == RESOURCE_EVIDENCE:
        if payload["evaluation_type"] == "role_trust":
            policy_identifier = None
        else:
            # Match the established direct-grant evidence contract. The native
            # evaluator still uses the policy version internally for variables.
            policy_identifier = payload["statement_id"]
            policy_version = None
    effect: Literal["Allow", "Deny"] = (
        "Deny" if str(statement.get("Effect", "")).casefold() == "deny" else "Allow"
    )
    return ConditionEvidence.from_scope(
        evaluation_type=payload["evaluation_type"],
        evaluation_scope=payload["evaluation_scope"],
        statement_id=payload["statement_id"],
        policy_identifier=policy_identifier,
        condition=statement.get("Condition") or None,
        resource=statement.get("Resource") if selector_unknown else None,
        not_resource=(statement.get("NotResource") if selector_unknown else None),
        evaluation_resource_arn=resource.arn if selector_unknown else None,
        policy_version=policy_version,
        effect=effect,
        resolution="true" if condition_resolved else "unknown",
        defaulted=not condition_resolved,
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


def _empty_account_rows() -> AccountPermissionRows:
    return AccountPermissionRows(
        standard=(),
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


def _close_result_store(
    con: duckdb.DuckDBPyConnection, database: str, directory: TemporaryDirectory[str]
) -> None:
    try:
        con.execute(f"DETACH {database}")
    except duckdb.ConnectionException:
        # Closing the owning lookup also closes its derived connections.
        pass
    finally:
        con.close()
        directory.cleanup()


class _AccountResultStore:
    """Persist evaluated facts in the caller's spillable DuckDB buffer pool.

    Attached storage also works when the collected database is read-only. Each
    replay owns a query result, so compositions can interleave projection scans.
    """

    def __init__(self, con: duckdb.DuckDBPyConnection | None) -> None:
        if con is None:
            con = duckdb.connect()
        else:
            con = con.cursor()
        configure_preprocessing_memory(con)
        self.con = con
        path = con.execute(
            "SELECT path FROM duckdb_databases() WHERE database_name = current_database() AND path IS NOT NULL"
        ).fetchone()
        self.directory = TemporaryDirectory(
            prefix="openhound-permissions-", dir=Path(path[0]).parent if path else None
        )
        self.database = "permissions_" + uuid4().hex
        filename = str(Path(self.directory.name) / "results.duckdb").replace("'", "''")
        con.execute(f"ATTACH '{filename}' AS {self.database} (READ_WRITE)")
        self._cleanup = finalize(
            self, _close_result_store, con, self.database, self.directory
        )
        self.table = f"{self.database}.routes"
        con.execute(f"""CREATE TABLE {self.table} (
            principal_arn VARCHAR, principal_account_id VARCHAR, action VARCHAR,
            output_arn VARCHAR, output_account_id VARCHAR, output_resource_type VARCHAR,
            resource_has_policy BOOLEAN, conditions VARCHAR, evaluation_arn VARCHAR,
            consumer VARCHAR, projection VARCHAR, ordinal BIGINT)""")
        self.pending: list[tuple] = []
        self.pending_bytes = 0
        self.ordinal = 0

    def add(self, route: EvaluatedIdentityRoute, *, consumer: str) -> None:
        projection = ACTION_TO_PROJECTION.get(route.action)
        self.pending.append(
            (
                route.principal_arn,
                route.principal_account_id,
                route.action,
                route.output_arn,
                route.output_account_id,
                route.output_resource_type,
                route.resource_has_policy,
                route.condition_evidence.to_json(),
                route.evaluation_arn,
                consumer,
                projection.value if projection else "",
                self.ordinal,
            )
        )
        self.pending_bytes += getsizeof(self.pending[-1]) + sum(
            getsizeof(value) for value in self.pending[-1]
        )
        self.ordinal += 1
        # Native request counts do not bound serialized condition evidence. Keep
        # Arrow conversion plus pending Python payloads within a byte budget too.
        if len(self.pending) >= 16384 or self.pending_bytes >= 8 * 1024**2:
            self.flush()

    def flush(self) -> None:
        if not self.pending:
            return
        names = [
            row[0] for row in self.con.execute(f"DESCRIBE {self.table}").fetchall()
        ]
        types = [pa.string()] * 6 + [pa.bool_()] + [pa.string()] * 4 + [pa.int64()]
        batch = pa.Table.from_arrays(
            [
                pa.array(values, type=kind)
                for values, kind in zip(zip(*self.pending), types, strict=True)
            ],
            names=names,
        )
        self.con.register("permission_batch", batch)
        try:
            self.con.execute(f"INSERT INTO {self.table} SELECT * FROM permission_batch")
        finally:
            self.con.unregister("permission_batch")
        self.pending.clear()
        self.pending_bytes = 0


class _StoredPermissionRows(Sequence):
    """Replay consolidated rows without copying an account into Python."""

    def __init__(
        self,
        store: _AccountResultStore,
        where: str,
        parameters: list[str],
        order: str,
        *,
        s3: bool = False,
    ) -> None:
        self.store = store
        self.where = where
        self.parameters = parameters
        self.order = order
        self.s3 = s3

    def __iter__(self) -> Iterator[Any]:
        con = self.store.con.cursor()
        try:
            # All ordering/grouping columns are scalar and can spill. Evidence
            # stays scalar until a single output route is consolidated in Python.
            def rows() -> Iterator[tuple]:
                groups = self.store.con.cursor()
                first_column = self.order.split(",", 1)[0]
                try:
                    after = None
                    while True:
                        groups.execute(
                            f"SELECT DISTINCT {first_column} FROM {self.store.table} "
                            f"WHERE ({self.where}) AND (? IS NULL OR {first_column} > ?) "
                            f"ORDER BY {first_column} LIMIT 64",
                            [*self.parameters, after, after],
                        )
                        keys = groups.fetchall()
                        if not keys:
                            break
                        after = keys[-1][0]
                        con.execute(
                            f"""SELECT principal_arn, principal_account_id, action,
                            output_arn, output_account_id, output_resource_type,
                            resource_has_policy, conditions, evaluation_arn
                            FROM {self.store.table} WHERE {self.where}
                              AND {first_column} IN (SELECT unnest(?))
                            ORDER BY {self.order}, ordinal""",
                            [*self.parameters, [key[0] for key in keys]],
                        )
                        while batch := con.fetchmany(1024):
                            yield from batch
                finally:
                    groups.close()

            def key(row: tuple) -> tuple:
                return (*row[:6], row[8]) if self.s3 else row[:6]

            for _, alternatives in groupby(rows(), key=key):
                remaining = iter(alternatives)
                first = next(remaining)
                evidence = ConditionEvidence.from_json(first[7])
                evidence_keys = {first[7]} if evidence else None
                has_policy = first[6]
                for row in remaining:
                    has_policy |= row[6]
                    if not ConditionEvidence.from_json(row[7]):
                        evidence = empty_condition_evidence()
                        evidence_keys = None
                    elif evidence_keys is not None and row[7] not in evidence_keys:
                        evidence = evidence.alternative(
                            ConditionEvidence.from_json(row[7])
                        )
                        evidence_keys.add(row[7])
                result = (*first[:6], has_policy, evidence.to_json())
                yield _s3_candidate(result, first[8]) if self.s3 else result
        finally:
            con.close()

    def __len__(self) -> int:
        keys = "principal_arn, principal_account_id, action, output_arn, output_account_id, output_resource_type"
        if self.s3:
            keys += ", evaluation_arn"
        con = self.store.con.cursor()
        try:
            result = con.execute(
                f"SELECT count(*) FROM (SELECT DISTINCT {keys} FROM {self.store.table} WHERE {self.where})",
                self.parameters,
            ).fetchone()
            assert result is not None
            return result[0]
        finally:
            con.close()

    @overload
    def __getitem__(self, index: int) -> Any: ...

    @overload
    def __getitem__(self, index: slice) -> tuple: ...

    def __getitem__(self, index: int | slice) -> Any:
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step < 0:
                return tuple(self[i] for i in range(start, stop, step))
            return tuple(islice(iter(self), start, stop, step))
        if index < 0:
            index += len(self)
        if index < 0:
            raise IndexError(index)
        try:
            return next(islice(iter(self), index, index + 1))
        except StopIteration:
            raise IndexError(index) from None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Sequence):
            return NotImplemented
        missing = object()
        return all(a == b for a, b in zip_longest(self, other, fillvalue=missing))


class _ResourcePermissionGroups(Mapping[str, Sequence]):
    def __init__(self, rows: _StoredPermissionRows) -> None:
        self.rows = rows

    def __iter__(self) -> Iterator[str]:
        con = self.rows.store.con.cursor()
        try:
            after = None
            while True:
                con.execute(
                    f"SELECT DISTINCT output_arn FROM {self.rows.store.table} "
                    f"WHERE ({self.rows.where}) AND (? IS NULL OR output_arn > ?) "
                    "ORDER BY output_arn LIMIT 64",
                    [*self.rows.parameters, after, after],
                )
                keys = con.fetchall()
                if not keys:
                    break
                after = keys[-1][0]
                yield from (key[0] for key in keys)
        finally:
            con.close()

    def __len__(self) -> int:
        con = self.rows.store.con.cursor()
        try:
            result = con.execute(
                f"SELECT count(DISTINCT output_arn) FROM {self.rows.store.table} "
                f"WHERE {self.rows.where}",
                self.rows.parameters,
            ).fetchone()
            assert result is not None
            return result[0]
        finally:
            con.close()

    def __getitem__(self, resource_arn: str) -> Sequence:
        con = self.rows.store.con.cursor()
        try:
            found = con.execute(
                f"SELECT 1 FROM {self.rows.store.table} WHERE ({self.rows.where}) "
                "AND output_arn = ? LIMIT 1",
                [*self.rows.parameters, resource_arn],
            ).fetchone()
            if found is None:
                raise KeyError(resource_arn)
        finally:
            con.close()
        order = self.rows.order
        if self.rows.s3:
            order = "output_arn, principal_arn, action, output_resource_type, principal_account_id, output_account_id, evaluation_arn"
        return _StoredPermissionRows(
            self.rows.store,
            f"({self.rows.where}) AND output_arn = ?",
            [*self.rows.parameters, resource_arn],
            order,
            s3=self.rows.s3,
        )


def account_local_permission_rows(rows: Iterable, account_id: str) -> Iterable:
    """Select local composition inputs without decoding foreign shadow facts.

    Primary role/resource projections still consume their complete stored views.
    IAM and EKS compositions operate within the actor's account.
    """
    if isinstance(rows, _StoredPermissionRows):
        return _StoredPermissionRows(
            rows.store,
            f"({rows.where}) AND (output_account_id IS NULL OR output_account_id = ?)",
            [*rows.parameters, account_id],
            rows.order,
            s3=rows.s3,
        )
    return (
        row
        for row in rows
        if (row[4] if isinstance(row, tuple) else row.resource_account_id)
        in (None, account_id)
    )


def resource_permission_groups(rows: Iterable) -> Mapping[str, Sequence]:
    """Keep resource projections replayable; small compatibility inputs stay bounded."""
    if isinstance(rows, _StoredPermissionRows):
        return _ResourcePermissionGroups(rows)
    iterator = iter(rows)
    buffered = list(islice(iterator, 16385))
    if len(buffered) <= 16384:
        grouped: dict[str, list] = {}
        for row in buffered:
            arn = (
                row.resource_arn
                if isinstance(row, S3PermissionCandidateRow)
                else row[3]
            )
            grouped.setdefault(arn, []).append(row)
        for candidates in grouped.values():
            candidates.sort(
                key=lambda candidate: (
                    candidate.principal_arn
                    if isinstance(candidate, S3PermissionCandidateRow)
                    else candidate[0]
                )
            )
        return grouped
    store = _AccountResultStore(None)
    is_s3 = isinstance(buffered[0], S3PermissionCandidateRow)
    for row in chain(buffered, iterator):
        if isinstance(row, S3PermissionCandidateRow):
            values = (
                row.principal_arn,
                row.principal_account_id,
                row.action,
                row.resource_arn,
                row.resource_account_id,
                row.resource_type,
                row.resource_has_policy,
                row.conditions,
            )
            evaluation_arn = row.evaluation_arn
        else:
            values = row
            evaluation_arn = row[3]
        store.add(
            EvaluatedIdentityRoute(
                principal_arn=values[0],
                principal_account_id=values[1],
                action=values[2],
                evaluation_arn=evaluation_arn,
                evaluation_account_id=values[4],
                evaluation_resource_type=values[5],
                output_arn=values[3],
                output_account_id=values[4],
                output_resource_type=values[5],
                resource_has_policy=values[6],
                condition_evidence=ConditionEvidence.from_json(values[7]),
            ),
            consumer="primary",
        )
    store.flush()
    return _ResourcePermissionGroups(
        _StoredPermissionRows(
            store,
            "consumer = 'primary'",
            [],
            "output_arn, principal_arn, action, output_resource_type, principal_account_id, output_account_id"
            + (", evaluation_arn" if is_s3 else ""),
            s3=is_s3,
        )
    )


def _s3_candidate(row: tuple, evaluation_arn: str) -> S3PermissionCandidateRow:
    conditions = row[7]
    return S3PermissionCandidateRow(
        principal_arn=row[0],
        principal_account_id=row[1],
        action=row[2],
        resource_arn=row[3],
        resource_account_id=row[4],
        resource_type=row[5],
        authorization_source="identity",
        statement_id=None,
        condition=None,
        boundary_mode=None,
        conditions=conditions,
        evaluation_arn=evaluation_arn,
        policy_resource_arn=row[3].split("/", 1)[0],
        resource_has_policy=row[6],
        contains_policy_variables="${" in conditions,
        requires_resource_context="resourcetag/" in conditions.lower(),
        requires_condition_evaluation=bool(ConditionEvidence.from_json(conditions)),
    )


def _account_rows(account_id: str, store: _AccountResultStore) -> AccountPermissionRows:
    store.flush()
    by_principal = "principal_arn, output_resource_type, output_arn, action, principal_account_id, output_account_id"
    by_resource = "output_arn, principal_arn, action, output_resource_type, principal_account_id, output_account_id"

    def selected(
        where: str,
        parameters: list[str],
        order: str = by_principal,
        *,
        s3: bool = False,
    ) -> _StoredPermissionRows:
        return _StoredPermissionRows(store, where, parameters, order, s3=s3)

    def resource(
        projection: PermissionProjection, resource_type: str
    ) -> _StoredPermissionRows:
        return selected(
            "consumer = 'primary' AND output_account_id = ? AND output_resource_type = ? AND projection = ?",
            [account_id, resource_type, projection.value],
            by_resource,
        )

    return AccountPermissionRows(
        standard=selected(
            "consumer = 'primary' AND principal_account_id = ? AND projection = ? AND (output_account_id IS NULL OR output_account_id = principal_account_id)",
            [account_id, PermissionProjection.STANDARD.value],
        ),
        principal=selected(
            "consumer = 'principal' AND principal_account_id = ?", [account_id]
        ),
        eks=selected(
            "consumer = 'primary' AND principal_account_id = ? AND action IN ("
            + ",".join("?" for _ in EKS_COMPOSITION_ACTIONS)
            + ")",
            [account_id, *sorted(EKS_COMPOSITION_ACTIONS)],
            "principal_arn, output_arn, action, output_resource_type, principal_account_id, output_account_id",
        ),
        role=resource(PermissionProjection.ROLE, "iam:role"),
        kms=resource(PermissionProjection.KMS, "kms:key"),
        lambda_=resource(PermissionProjection.LAMBDA, "lambda:function"),
        ec2=resource(PermissionProjection.EC2, "ec2:instance"),
        ssm=resource(PermissionProjection.SSM, "ssm:parameter"),
        s3=selected(
            "consumer = 'primary' AND output_account_id = ? AND output_resource_type = 's3:bucket' AND projection = ?",
            [account_id, PermissionProjection.S3.value],
            by_resource + ", evaluation_arn",
            s3=True,
        ),
        all=selected("consumer = 'primary'", []),
    )


def evaluate_native_account_batches(
    account_id: str,
    batch_rows: Iterable[tuple[Any, ...]],
    *,
    kms_via_ssm: bool = False,
    connection: duckdb.DuckDBPyConnection | None = None,
) -> AccountPermissionRows:
    """Evaluate bounded batches, optionally restricted to SSM-forwarded KMS actions.

    The separate prerequisite pass applies identity, key policy, boundary and
    Organizations controls in the forwarding context. Its results must never be
    used to emit direct KMS edges.
    """
    rows = iter(batch_rows)
    first = next(rows, None)
    if first is None:
        return _empty_account_rows()
    if first[2] is None:
        raise RuntimeError("native conversion batches are missing their account header")

    store = _AccountResultStore(connection)
    evidence_cache: dict[tuple[Any, ...], ConditionEvidence] = {}

    for row in chain((first,), rows):
        evidence_cache.clear()
        if row[2] is not None:
            principal_json = list(row[2])
            if kms_via_ssm:
                forwarded_principals = []
                for program in principal_json:
                    payload = json.loads(program)
                    values = payload.setdefault("context", {}).setdefault("values", {})
                    values["kms:calleraccount"] = values.get("aws:principalaccount")
                    forwarded_principals.append(json.dumps(payload))
                principal_json = forwarded_principals
            organization_json = list(row[3] or ())
            evaluator = NativeEvaluator(principal_json, organization_json)
            principal_programs = tuple(
                _principal_program(item) for item in principal_json
            )
            organization_programs = tuple(
                _organization_program(item) for item in organization_json
            )
        resource_json = list(row[4] or ())
        requests = row[5] or ()
        if kms_via_ssm:
            requests = tuple(
                request
                for request in requests
                if request["action"] in {"kms:Decrypt", "kms:Encrypt"}
                and request["output_resource_type"] == "kms:key"
            )
            if not requests:
                continue
            forwarded_resources = []
            for program in resource_json:
                payload = json.loads(program)
                if payload.get("resource_type") == "kms:key":
                    region = payload["arn"].split(":")[3]
                    payload.setdefault("context", {}).setdefault("values", {})[
                        "kms:viaservice"
                    ] = [f"ssm.{region}.amazonaws.com"]
                forwarded_resources.append(json.dumps(payload))
            resource_json = forwarded_resources
        resource_programs = tuple(_resource_program(item) for item in resource_json)
        if not requests:
            continue
        principal_ids = [request["principal_id"] for request in requests]
        actions = [request["action"] for request in requests]
        resource_ids = [request["resource_id"] for request in requests]
        scp_ids = [request["scp_program_id"] for request in requests]
        rcp_ids = [request["rcp_program_id"] for request in requests]
        authorization_source_ids = [
            request["authorization_source_id"] for request in requests
        ]
        require_identity_allow = [
            request["require_identity_allow"] for request in requests
        ]
        evaluate_resource_policy = [
            request["evaluate_resource_policy"] for request in requests
        ]
        require_resource_policy_allow = [
            request["require_resource_policy_allow"] for request in requests
        ]
        require_boundary_allow = [
            request["require_boundary_allow"] for request in requests
        ]
        states, conditional_evidence = evaluator.evaluate_resource_batch_actions(
            resource_json,
            principal_ids,
            actions,
            resource_ids,
            scp_ids,
            rcp_ids,
            authorization_source_ids,
            require_identity_allow,
            evaluate_resource_policy,
            require_resource_policy_allow,
            require_boundary_allow,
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
                    # Each entry owns a complete conditional policy program. A
                    # request-count bound alone can retain hundreds of large copies.
                    if len(evidence_cache) >= 16:
                        evidence_cache.clear()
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
                and request["require_identity_allow"]
                and principal.principal_arn == request["output_arn"]
            ):
                continue
            store.add(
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
                ),
                consumer=request["consumer"],
            )
    return _account_rows(account_id, store)
