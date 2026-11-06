from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from functools import lru_cache
from heapq import merge
from itertools import chain, groupby
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any
from weakref import finalize

from dlt.common import json

from openhound_aws.graph import Edge
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.ec2_permissions import EC2InstancePermissionProjector
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
)
from openhound_aws.permissions.eks_compositions import (
    CREATE_POD_IDENTITY_ASSOCIATION_ACTION,
    POD_IDENTITY_SERVICE,
    EKSCompositions,
    eks_permission_edge,
)
from openhound_aws.permissions.kms_permissions import KMSPermissionProjector
from openhound_aws.permissions.lambda_permissions import LambdaPermissionProjector
from openhound_aws.permissions.native_evaluation import (
    account_local_permission_rows,
    resource_permission_groups,
)
from openhound_aws.permissions.principal_compositions import PrincipalCompositions
from openhound_aws.permissions.principal_evaluation import (
    ROLE_SELF_PERMISSION_ACTIONS,
    USER_SELF_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.s3_permissions import (
    S3AuthorizationContext,
    S3Permissions,
)
from openhound_aws.permissions.ssm_permissions import SSMParameterPermissionProjector
from openhound_aws.permissions.targets import (
    PERMISSION_TARGETS_BY_RESOURCE_TYPE,
    PermissionTarget,
)
from openhound_aws.permissions.types import (
    AccountPermissionRows,
    PermissionLookupRow,
    ProvisionalPermission,
    S3PermissionCandidateRow,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


@dataclass(frozen=True, slots=True)
class _S3CandidateRows:
    """Replay ordered identity facts and a bucket's bounded scalar cursor."""

    identity: Iterable[S3PermissionCandidateRow]
    direct: Iterable[S3PermissionCandidateRow | tuple[Any, ...]]

    def __iter__(self) -> Iterator[S3PermissionCandidateRow]:
        direct = (S3PermissionCandidateRow.from_lookup_row(row) for row in self.direct)
        return merge(self.identity, direct, key=lambda row: row.principal_arn)


@dataclass(slots=True)
class AccountKMSContext:
    """KMS evaluators and identifier aliases shared within one account pass."""

    evaluators_by_arn: Mapping[str, KMSPermissionProjector]
    evaluators_by_identifier: Mapping[str, KMSPermissionProjector]


@dataclass(slots=True)
class AccountProjectionContext:
    """Account-scoped state shared by registered projection handlers."""

    account_id: str
    lookup: AWSLookup
    kms_context: AccountKMSContext | None = None
    ssm_kms_context: AccountKMSContext | None = None


ProjectionHandler = Callable[
    [AccountProjectionContext, Iterable],
    Iterator[Edge],
]


@dataclass(frozen=True, slots=True)
class ProjectionRoute:
    """Connect one projection to its allowed-row input and graph-output function.

    Authorization is already complete when the handler runs. The handler only turns
    those allowed rows into final graph edges, optionally using collected account or
    resource state from ``AccountProjectionContext``.
    """

    row_field: str
    handler: ProjectionHandler


PROJECTION_ROUTES: dict[PermissionProjection, ProjectionRoute] = {}
ACCOUNT_PERMISSION_ROW_FIELDS = frozenset(
    field.name for field in fields(AccountPermissionRows)
)


def projection_handler(
    projection: PermissionProjection,
    *,
    row_field: str,
) -> Callable[[ProjectionHandler], ProjectionHandler]:
    """Register the graph-output function for one projection's authorized rows.

    The decorated function must accept ``(context, rows)``. Registration only records
    the function and its ``AccountPermissionRows`` field; it does not wrap or alter the
    function. ``account_permission_edges`` invokes every registered route once. The
    handler must not evaluate IAM policy: Rust has already made the authorization
    decision and supplied only the rows this output path consumes.

    Most permission definitions use ``STANDARD``. Add a named handler only when a
    direct principal-to-resource edge cannot represent the result because projection
    needs resource state, different endpoints, or multiple allowed permissions.
    """
    if row_field not in ACCOUNT_PERMISSION_ROW_FIELDS:
        raise ValueError(f"Unknown AccountPermissionRows field: {row_field}")

    def register(handler: ProjectionHandler) -> ProjectionHandler:
        if projection in PROJECTION_ROUTES:
            raise ValueError(f"Duplicate projection handler: {projection.value}")
        PROJECTION_ROUTES[projection] = ProjectionRoute(row_field, handler)
        return handler

    return register


@projection_handler(PermissionProjection.STANDARD, row_field="standard")
def account_final_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Route one account's finalized permissions to their target models."""
    yield from _dispatch_final_permissions(
        rows,
        PERMISSION_TARGETS_BY_RESOURCE_TYPE,
    )


@projection_handler(PermissionProjection.PRINCIPAL, row_field="principal")
def account_principal_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Generate STS-self and composite edges from one account-scoped stream."""
    for principal_arn, principal_rows in groupby(
        account_local_permission_rows(rows, context.account_id), key=_principal_arn
    ):
        permissions = tuple(
            ProvisionalPermission.from_lookup_row(row) for row in principal_rows
        )
        if ":user/" in principal_arn:
            resource_type = "iam:user"
            self_actions = USER_SELF_PERMISSION_ACTIONS
        elif ":role/" in principal_arn:
            resource_type = "iam:role"
            self_actions = ROLE_SELF_PERMISSION_ACTIONS
        else:
            continue

        scope = Permissions(principal_arn, context.lookup, self_actions)
        evaluated = scope.identity_permissions(
            self_actions,
            permissions=permissions,
        )
        for candidate in scope.project(evaluated):
            yield permission_edge(
                replace(
                    candidate,
                    resource_arn=principal_arn,
                    resource_type=resource_type,
                )
            )

        compositions = PrincipalCompositions(
            context.lookup,
            principal_arn,
            permissions,
        )
        for candidate in compositions.permission_candidates:
            yield permission_edge(candidate)


def account_eks_permission_edges(
    principal_account_id: str,
    lookup: AWSLookup,
    rows: Iterable[PermissionLookupRow],
    pass_role_rows: Iterable[PermissionLookupRow] = (),
) -> Iterator[Edge]:
    """Compose EKS capabilities from one account-scoped permission stream.

    PassRole rows come from the principal projection because IAM owns that action;
    merge them by principal so Pod Identity authorization can pair them with EKS rows.
    """
    trusted_roles: tuple[str, ...] | None = None
    account_rows = merge(
        account_local_permission_rows(rows, principal_account_id),
        account_local_permission_rows(pass_role_rows, principal_account_id),
        key=_principal_arn,
    )
    for principal_arn, principal_rows in groupby(account_rows, key=_principal_arn):
        permissions = tuple(
            ProvisionalPermission.from_lookup_row(row) for row in principal_rows
        )
        if ":user/" not in principal_arn and ":role/" not in principal_arn:
            continue
        if trusted_roles is None and any(
            permission.action == CREATE_POD_IDENTITY_ASSOCIATION_ACTION
            for permission in permissions
        ):
            trusted_roles = tuple(
                sorted(
                    {
                        role_arn
                        for role_arn, trusted_service in lookup.role_trusted_services(
                            principal_account_id
                        )
                        if trusted_service in {POD_IDENTITY_SERVICE, "*"}
                    }
                )
            )
        compositions = EKSCompositions(
            principal_account_id,
            principal_arn,
            permissions,
            trusted_roles or (),
        )
        for candidate in compositions.permission_candidates:
            yield eks_permission_edge(candidate)


@projection_handler(PermissionProjection.ROLE, row_field="role")
def account_role_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project native-evaluated role permissions by target role."""
    finalized_rows = (row for row in rows if row[2] == "sts:AssumeRole")
    for _, endpoint_rows in groupby(finalized_rows, key=_permission_endpoint):
        yield from finalized_permission_edges(endpoint_rows, "iam:role")


@projection_handler(PermissionProjection.KMS, row_field="kms")
def account_kms_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Prepare reusable KMS state and project the account's KMS permissions."""
    grouped = resource_permission_groups(rows)
    replay = (
        rows if isinstance(rows, Sequence) else chain.from_iterable(grouped.values())
    )
    kms_context = build_account_kms_context(
        context.account_id,
        context.lookup,
        grouped,
    )
    context.kms_context = kms_context
    # Emit from the caller's existing resource-ordered stream. Keep the shared
    # replay map for SSM prerequisites without rescanning it once per key.
    for resource_arn, key_rows in groupby(replay, key=_resource_arn):
        key = kms_context.evaluators_by_arn[resource_arn]
        for _, endpoint_rows in groupby(key_rows, key=_permission_endpoint):
            projector = KMSPermissionProjector(
                key.key_manager,
                permission_rows=endpoint_rows,
                key_state=key.key_state,
            )
            for candidate in projector.permission_candidates:
                yield permission_edge(candidate)


def _close_metadata(
    con: sqlite3.Connection, directory: TemporaryDirectory[str]
) -> None:
    con.close()
    directory.cleanup()


class _DiskMetadata(Mapping[str, Any]):
    """Scalar KMS inventory with a fixed SQLite page cache, independent of size."""

    def __init__(self, client=None) -> None:
        parent = None
        if client is not None:
            cursor = client.cursor()
            try:
                path = cursor.execute(
                    "SELECT path FROM duckdb_databases() WHERE database_name = current_database() AND path IS NOT NULL"
                ).fetchone()
                if path:
                    parent = Path(path[0]).parent
            finally:
                cursor.close()
        self.directory = TemporaryDirectory(prefix="openhound-kms-", dir=parent)
        self.con = sqlite3.connect(self.directory.name + "/metadata.sqlite")
        self.con.execute("PRAGMA cache_size = -2048")
        self.con.execute("PRAGMA journal_mode = OFF")
        self.con.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
        self.cleanup = finalize(self, _close_metadata, self.con, self.directory)

    def __setitem__(self, key: str, value: Any) -> None:
        self.con.execute(
            "INSERT OR REPLACE INTO metadata VALUES (?, ?)", (key, json.dumps(value))
        )

    def __getitem__(self, key: str) -> Any:
        result = self.con.execute(
            "SELECT value FROM metadata WHERE key = ?", (key,)
        ).fetchone()
        if result is None:
            raise KeyError(key)
        return json.loads(result[0])

    def __iter__(self) -> Iterator[str]:
        cursor = self.con.execute("SELECT key FROM metadata ORDER BY key")
        try:
            for (key,) in cursor:
                yield key
        finally:
            cursor.close()

    def __len__(self) -> int:
        return self.con.execute("SELECT count(*) FROM metadata").fetchone()[0]


def build_account_kms_context(
    resource_account_id: str,
    lookup: AWSLookup,
    permission_rows: Iterable[tuple] | Mapping[str, Sequence],
    *,
    ssm_forwarded: bool = False,
) -> AccountKMSContext:
    """Index key metadata and replay permissions for one key at a time."""
    permissions_by_key = (
        permission_rows
        if isinstance(permission_rows, Mapping)
        else resource_permission_groups(permission_rows)
    )
    contexts = _DiskMetadata(getattr(lookup, "client", None))
    aliases = _DiskMetadata(getattr(lookup, "client", None))
    for (
        key_arn,
        _,
        key_manager,
        aliases_json,
        key_state,
    ) in lookup.iter_kms_evaluation_contexts_for_account(resource_account_id):
        contexts[key_arn] = (key_manager, key_state)
        aliases[key_arn] = key_arn
        key_prefix = key_arn.rsplit(":", 1)[0] + ":"
        for alias in json.loads(aliases_json or "[]"):
            alias_name = alias.get("AliasName")
            alias_arn = alias.get("AliasArn")
            if alias_name:
                qualified_alias = key_prefix + alias_name
                if alias_arn and alias_arn != qualified_alias:
                    continue
                aliases[qualified_alias] = key_arn
            elif alias_arn and alias_arn.startswith(key_prefix + "alias/"):
                aliases[alias_arn] = key_arn
    for key in permissions_by_key:
        if key not in contexts:
            contexts[key] = (None, None)
        aliases[key] = key
    contexts.con.commit()
    aliases.con.commit()
    evaluators = _KMSProjectors(
        contexts, permissions_by_key, ssm_forwarded=ssm_forwarded
    )
    return AccountKMSContext(
        evaluators_by_arn=evaluators,
        evaluators_by_identifier=_KMSAliases(aliases, evaluators),
    )


class _KMSProjectors(Mapping[str, KMSPermissionProjector]):
    """Retain one key's permissions while replaying account-wide finalized facts."""

    def __init__(
        self,
        contexts: Mapping[str, tuple[str | None, str | None]],
        rows: Mapping[str, Sequence],
        *,
        ssm_forwarded: bool,
    ) -> None:
        self.contexts = contexts
        self.rows = rows
        self.ssm_forwarded = ssm_forwarded
        self.cached_key: str | None = None
        self.cached: KMSPermissionProjector | None = None

    def __iter__(self) -> Iterator[str]:
        return iter(self.contexts)

    def __len__(self) -> int:
        return len(self.contexts)

    def __getitem__(self, key: str) -> KMSPermissionProjector:
        if key != self.cached_key or self.cached is None:
            manager, state = self.contexts[key]
            self.cached = None
            self.cached = KMSPermissionProjector(
                manager,
                permission_rows=self.rows.get(key, ()),
                key_state=state,
                ssm_forwarded=self.ssm_forwarded,
                permissions_ordered_by_principal=True,
            )
            self.cached_key = key
        return self.cached


class _KMSAliases(Mapping[str, KMSPermissionProjector]):
    def __init__(self, aliases: Mapping[str, str], evaluators: _KMSProjectors) -> None:
        self.aliases = aliases
        self.evaluators = evaluators
        self._resolve = lru_cache(maxsize=256)(aliases.__getitem__)

    def __iter__(self) -> Iterator[str]:
        return iter(self.aliases)

    def __len__(self) -> int:
        return len(self.aliases)

    def __getitem__(self, key: str) -> KMSPermissionProjector:
        return self.evaluators[self._resolve(key)]


@projection_handler(PermissionProjection.LAMBDA, row_field="lambda_")
def account_lambda_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project native-finalized Lambda permissions from account streams."""
    for _, function_rows in groupby(rows, key=_permission_endpoint):
        permissions = LambdaPermissionProjector(function_rows)
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


@projection_handler(PermissionProjection.EC2, row_field="ec2")
def account_ec2_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project finalized EC2 permissions using collected instance state."""
    contexts = iter(
        context.lookup.iter_resource_permission_contexts_for_account(
            context.account_id,
            resource_types=("ec2:instance",),
        )
    )
    current = next(contexts, None)
    for resource_arn, resource_rows in groupby(rows, key=_resource_arn):
        while current is not None and current[0] < resource_arn:
            current = next(contexts, None)
        if current is None or current[0] != resource_arn:
            continue
        instance, is_ssm_managed = json.loads(current[3]), current[4]
        root_device_name = instance.get("RootDeviceName")
        has_ebs_root_volume = any(
            mapping.get("DeviceName") == root_device_name
            and isinstance(mapping.get("Ebs"), dict)
            and bool(mapping["Ebs"].get("VolumeId"))
            for mapping in instance.get("BlockDeviceMappings") or ()
        )
        for _, endpoint_rows in groupby(resource_rows, key=_permission_endpoint):
            permissions = EC2InstancePermissionProjector(
                has_ebs_root_volume,
                permission_rows=endpoint_rows,
                is_ssm_managed=is_ssm_managed,
            )
            for candidate in permissions.permission_candidates:
                yield permission_edge(candidate)


@projection_handler(PermissionProjection.SSM, row_field="ssm")
def account_ssm_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project finalized SSM access with account-batched KMS prerequisites."""
    if context.kms_context is None:
        raise RuntimeError("KMS projection must run before SSM projection")

    contexts = iter(
        context.lookup.iter_resource_permission_contexts_for_account(
            context.account_id,
            resource_types=("ssm:parameter",),
        )
    )
    current = next(contexts, None)
    for resource_arn, resource_rows in groupby(rows, key=_resource_arn):
        while current is not None and current[0] < resource_arn:
            current = next(contexts, None)
        if current is None or current[0] != resource_arn:
            continue
        region, parameter = current[2], json.loads(current[3])
        if parameter.get("Type") == "SecureString" and parameter.get("KeyId"):
            if context.ssm_kms_context is None:
                context.ssm_kms_context = build_account_kms_context(
                    context.account_id,
                    context.lookup,
                    context.lookup.ssm_kms_permission_rows(context.account_id),
                    ssm_forwarded=True,
                )
            kms_context = context.ssm_kms_context
        else:
            kms_context = context.kms_context
        for _, endpoint_rows in groupby(resource_rows, key=_permission_endpoint):
            permissions = SSMParameterPermissionProjector(
                context.account_id,
                region,
                parameter.get("Type"),
                parameter.get("KeyId"),
                context.lookup,
                permission_rows=endpoint_rows,
                kms_permissions=kms_context.evaluators_by_identifier,
            )
            for candidate in permissions.permission_candidates:
                yield permission_edge(candidate)


@projection_handler(PermissionProjection.S3, row_field="s3")
def account_s3_permission_edges(
    context: AccountProjectionContext,
    identity_rows: Iterable[S3PermissionCandidateRow],
) -> Iterator[Edge]:
    """Evaluate bucket and bounded object permissions from one account scan."""
    identity_by_bucket = resource_permission_groups(identity_rows)

    iam_principals = tuple(
        context.lookup.iam_principals_for_account(context.account_id)
    )
    current_bucket: str | None = None
    evaluator: S3Permissions | None = None
    covered_namespace_capabilities: set[tuple[str, str]] = set()
    for partition in context.lookup.iter_s3_conversion_partitions_for_account(
        context.account_id
    ):
        if partition.bucket_arn != current_bucket:
            if partition.partition_id != 0:
                raise RuntimeError(
                    "S3 conversion partitions must start at partition zero"
                )
            current_bucket = partition.bucket_arn
            covered_namespace_capabilities = set()
            evaluator = S3Permissions(
                partition.bucket_arn,
                partition.account_id,
                "s3:bucket",
                context.lookup,
                policy_is_public=partition.policy_is_public,
                candidate_rows=_S3CandidateRows(
                    identity_by_bucket.get(partition.bucket_arn, ()),
                    partition.candidates,
                ),
                candidates_ordered_by_principal=True,
                statement_rows=partition.statements,
                authorization_context=S3AuthorizationContext(
                    object_ownership=partition.object_ownership,
                    ignore_public_acls=partition.ignore_public_acls,
                    restrict_public_buckets=partition.restrict_public_buckets,
                    resource_tags=partition.resource_tags,
                    resource_tags_known=partition.resource_tags_known,
                ),
                object_request_rows=partition.object_requests,
                iam_principals=iam_principals,
            )
            for candidate in evaluator.permission_candidates:
                yield permission_edge(candidate)

        if evaluator is None:
            raise RuntimeError("S3 conversion partition is missing its bucket context")
        for candidate in evaluator.object_permission_candidates(
            partition.object_arns,
            covered_namespace_capabilities=covered_namespace_capabilities,
        ):
            yield permission_edge(candidate)


missing_projection_handlers = set(PermissionProjection) - PROJECTION_ROUTES.keys()
if missing_projection_handlers:
    missing = ", ".join(
        sorted(projection.value for projection in missing_projection_handlers)
    )
    raise ValueError(f"Missing projection handlers: {missing}")


def account_permission_edges(
    account_id: str,
    lookup: AWSLookup,
) -> Iterator[Edge]:
    """Generate every account permission family from one shared evaluation."""
    shared: AccountPermissionRows = lookup.account_permission_rows(account_id)
    context = AccountProjectionContext(account_id, lookup)

    # Enum order is the projection execution order. KMS intentionally precedes SSM so
    # both routes reuse one compiled KMS context.
    for projection in PermissionProjection:
        route = PROJECTION_ROUTES[projection]
        rows = getattr(shared, route.row_field)

        # Rust has already authorized these rows. This call only converts them into
        # graph edges; a specialized handler may additionally apply collected state
        # or combine allowed facts, but it must not reevaluate IAM policy.
        yield from route.handler(context, rows)

        # EKS compositions consume an additional copy of the account permission stream;
        # they are not the primary projection owner of those actions.
        if projection == PermissionProjection.PRINCIPAL:
            yield from account_eks_permission_edges(
                account_id,
                lookup,
                iter(shared.eks),
                pass_role_rows=(
                    row for row in shared.principal if row[2] == "iam:PassRole"
                ),
            )


def _principal_arn(row: tuple | ProvisionalPermission) -> str:
    return row[0] if isinstance(row, tuple) else row.principal_arn


def _resource_arn(row: tuple | ProvisionalPermission) -> str:
    return row[3] if isinstance(row, tuple) else row.resource_arn


def _permission_endpoint(row: tuple) -> tuple[str, str, str]:
    return row[0], row[5], row[3]


def _dispatch_final_permissions(
    rows: Iterable[tuple],
    targets: dict[str, PermissionTarget],
) -> Iterator[Edge]:
    """Group finalized facts by principal and graph target before projection."""
    for (_, resource_type, _), endpoint_rows in groupby(
        rows,
        key=_permission_endpoint,
    ):
        target = targets.get(resource_type)
        if target is None:
            raise ValueError(
                f"No account-final permission target registered for '{resource_type}'"
            )
        yield from target.permission_edges(endpoint_rows)
