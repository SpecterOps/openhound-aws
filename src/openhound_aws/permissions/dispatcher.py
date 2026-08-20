from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, fields, replace
from functools import cache
from itertools import chain, groupby
from typing import TYPE_CHECKING

from dlt.common import json
from openhound.core.asset import EdgeDef

from openhound_aws.graph import Edge
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import (
    PERMISSION_DEFINITIONS,
    actions_for_resource_type,
)
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.ec2_permissions import (
    EC2_PERMISSION_ACTIONS,
    EC2InstancePermissionProjector,
)
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.eks_compositions import (
    CREATE_POD_IDENTITY_ASSOCIATION_ACTION,
    POD_IDENTITY_SERVICE,
    EKSCompositions,
    eks_composite_edge_definitions,
    eks_permission_edge,
)
from openhound_aws.permissions.kms_permissions import (
    KMS_PERMISSION_ACTIONS,
    KMSPermissionProjector,
)
from openhound_aws.permissions.lambda_permissions import (
    LAMBDA_PERMISSION_ACTIONS,
    LambdaPermissionProjector,
)
from openhound_aws.permissions.principal_compositions import (
    PrincipalCompositions,
    principal_composite_edge_definitions,
)
from openhound_aws.permissions.principal_evaluation import (
    ROLE_SELF_PERMISSION_ACTIONS,
    USER_SELF_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.s3_permissions import (
    S3AuthorizationContext,
    S3Permissions,
)
from openhound_aws.permissions.ssm_permissions import (
    SSM_PARAMETER_PERMISSION_ACTIONS,
    SSMParameterPermissionProjector,
)
from openhound_aws.permissions.targets import (
    PERMISSION_TARGETS,
    PERMISSION_TARGETS_BY_RESOURCE_TYPE,
    PermissionTarget,
)
from openhound_aws.permissions.types import (
    AccountPermissionRows,
    ProvisionalPermission,
    S3PermissionCandidateRow,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

ACCOUNT_S3_FAST_RESOURCE_TYPES = tuple(
    target.resource_type
    for target in PERMISSION_TARGETS
    if target.receives_s3_fast_path
)
ROLE_PERMISSION_ACTIONS = actions_for_resource_type("iam:role") - {
    "iam:CreateRole",
    "iam:PassRole",
}


@dataclass(slots=True)
class AccountKMSContext:
    """KMS evaluators and identifier aliases shared within one account pass."""

    evaluators_by_arn: dict[str, KMSPermissionProjector]
    evaluators_by_identifier: dict[str, KMSPermissionProjector]


@dataclass(slots=True)
class AccountProjectionContext:
    """Account-scoped state shared by registered projection handlers."""

    account_id: str
    lookup: AWSLookup
    kms_context: AccountKMSContext | None = None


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


@cache
def account_final_permission_edge_definitions() -> tuple[EdgeDef, ...]:
    """Declare every permission edge transported by the Account asset."""
    actions_by_resource_type: dict[str, set[str]] = {}
    account_transport_resource_types = set(ACCOUNT_S3_FAST_RESOURCE_TYPES)
    for definition in PERMISSION_DEFINITIONS:
        if definition.edge_kind is None:
            continue
        graph_resource_types = set(definition.resource_types)
        if (
            definition.target is not None
            and definition.target.parent_resource_type
            in account_transport_resource_types
        ):
            graph_resource_types.add(definition.target.parent_resource_type)
        for resource_type in graph_resource_types:
            if (
                definition.projection != PermissionProjection.STANDARD
                and resource_type not in account_transport_resource_types
            ):
                continue
            actions_by_resource_type.setdefault(resource_type, set()).add(
                definition.action
            )

    return tuple(
        edge_definition
        for resource_type, actions in actions_by_resource_type.items()
        for edge_definition in permission_edge_definitions(resource_type, actions)
    )


@cache
def account_permission_edge_definitions() -> tuple[EdgeDef, ...]:
    """Declare permission edges emitted while converting an Account asset."""
    definitions = (
        *account_final_permission_edge_definitions(),
        *permission_edge_definitions("iam:role", ROLE_PERMISSION_ACTIONS),
        *permission_edge_definitions("kms:key", KMS_PERMISSION_ACTIONS),
        *permission_edge_definitions(
            "lambda:function",
            LAMBDA_PERMISSION_ACTIONS,
        ),
        *permission_edge_definitions("ec2:instance", EC2_PERMISSION_ACTIONS),
        *permission_edge_definitions(
            "ssm:parameter",
            SSM_PARAMETER_PERMISSION_ACTIONS,
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.KMS_KEY,
            kind=ek.CAN_SELF_GRANT_KMS_OPS,
            description="AWS user can create a KMS grant for itself",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.KMS_KEY,
            kind=ek.CAN_SELF_GRANT_KMS_OPS,
            description="AWS role can create a KMS grant for itself",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.USER,
            kind=ek.CAN_GET_FEDERATION_TOKEN,
            description="IAM user can request a federated user token",
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.USER,
            kind=ek.CAN_GET_SESSION_TOKEN,
            description="IAM user can request a session token",
        ),
        EdgeDef(
            start=nk.ROLE,
            end=nk.ROLE,
            kind=ek.CAN_GET_SESSION_TOKEN,
            description="IAM role can request a session token",
        ),
        *principal_composite_edge_definitions(nk.USER),
        *principal_composite_edge_definitions(nk.ROLE),
        *eks_composite_edge_definitions(nk.USER),
        *eks_composite_edge_definitions(nk.ROLE),
    )
    unique: dict[tuple[str, str, str], EdgeDef] = {}
    for definition in definitions:
        unique.setdefault(
            (definition.start, definition.end, definition.kind),
            definition,
        )
    return tuple(unique.values())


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
    for principal_arn, principal_rows in groupby(rows, key=_principal_arn):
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
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Compose EKS capabilities from one account-scoped permission stream."""
    trusted_roles: tuple[str, ...] | None = None
    for principal_arn, principal_rows in groupby(rows, key=_principal_arn):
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
    yield from finalized_permission_edges(finalized_rows, "iam:role")


@projection_handler(PermissionProjection.KMS, row_field="kms")
def account_kms_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Prepare reusable KMS state and project the account's KMS permissions."""
    kms_context = build_account_kms_context(
        context.account_id,
        context.lookup,
        rows,
    )
    context.kms_context = kms_context
    for resource_arn in sorted(kms_context.evaluators_by_arn):
        for candidate in kms_context.evaluators_by_arn[
            resource_arn
        ].permission_candidates:
            yield permission_edge(candidate)


def build_account_kms_context(
    resource_account_id: str,
    lookup: AWSLookup,
    permission_rows: Iterable[tuple],
) -> AccountKMSContext:
    """Load and compile each account KMS key exactly once."""
    permissions_by_key: dict[str, list[tuple]] = defaultdict(list)
    for row in permission_rows:
        permissions_by_key[_resource_arn(row)].append(row)
    key_contexts = tuple(
        lookup.iter_kms_evaluation_contexts_for_account(resource_account_id)
    )

    known_key_arns = {row[0] for row in key_contexts}
    key_contexts = (*key_contexts, *(
        (key_arn, None, None, "[]", None)
        for key_arn in sorted(set(permissions_by_key) - known_key_arns)
    ))

    evaluators_by_arn: dict[str, KMSPermissionProjector] = {}
    evaluators_by_identifier: dict[str, KMSPermissionProjector] = {}
    for key_arn, key_id, key_manager, aliases_json, key_state in key_contexts:
        evaluator = KMSPermissionProjector(
            key_manager,
            permission_rows=permissions_by_key.get(key_arn, ()),
            key_state=key_state,
        )
        evaluators_by_arn[key_arn] = evaluator
        evaluators_by_identifier[key_arn] = evaluator
        if key_id:
            evaluators_by_identifier[key_id] = evaluator
        for alias in json.loads(aliases_json or "[]"):
            for value in (alias.get("AliasName"), alias.get("AliasArn")):
                if value:
                    evaluators_by_identifier[value] = evaluator

    return AccountKMSContext(
        evaluators_by_arn=evaluators_by_arn,
        evaluators_by_identifier=evaluators_by_identifier,
    )


@projection_handler(PermissionProjection.LAMBDA, row_field="lambda_")
def account_lambda_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project native-finalized Lambda permissions from account streams."""
    permissions_by_function: dict[str, list[tuple]] = defaultdict(list)
    for row in rows:
        permissions_by_function[_resource_arn(row)].append(row)
    for resource_arn in sorted(permissions_by_function):
        permissions = LambdaPermissionProjector(
            iter(permissions_by_function.get(resource_arn, ())),
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


@projection_handler(PermissionProjection.EC2, row_field="ec2")
def account_ec2_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Project finalized EC2 permissions using collected instance state."""
    contexts = {
        resource_arn: (json.loads(resource_context), is_ssm_managed)
        for resource_arn, _, _, resource_context, is_ssm_managed in (
            context.lookup.iter_resource_permission_contexts_for_account(
                context.account_id,
                resource_types=("ec2:instance",),
            )
        )
    }
    for resource_arn, permission_rows in groupby(rows, key=_resource_arn):
        resource_context = contexts.get(resource_arn)
        if resource_context is None:
            continue
        instance, is_ssm_managed = resource_context
        root_device_name = instance.get("RootDeviceName")
        has_ebs_root_volume = any(
            mapping.get("DeviceName") == root_device_name
            and isinstance(mapping.get("Ebs"), dict)
            and bool(mapping["Ebs"].get("VolumeId"))
            for mapping in instance.get("BlockDeviceMappings") or ()
        )
        permissions = EC2InstancePermissionProjector(
            has_ebs_root_volume,
            permission_rows=tuple(permission_rows),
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

    contexts = {
        resource_arn: (region, json.loads(resource_context))
        for resource_arn, _, region, resource_context, _ in (
            context.lookup.iter_resource_permission_contexts_for_account(
                context.account_id,
                resource_types=("ssm:parameter",),
            )
        )
    }
    for resource_arn, permission_rows in groupby(rows, key=_resource_arn):
        resource_context = contexts.get(resource_arn)
        if resource_context is None:
            continue
        region, parameter = resource_context
        permissions = SSMParameterPermissionProjector(
            context.account_id,
            region,
            parameter.get("Type"),
            parameter.get("KeyId"),
            context.lookup,
            permission_rows=tuple(permission_rows),
            kms_permissions=context.kms_context.evaluators_by_identifier,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


@projection_handler(PermissionProjection.S3, row_field="s3")
def account_s3_permission_edges(
    context: AccountProjectionContext,
    identity_rows: Iterable[S3PermissionCandidateRow],
) -> Iterator[Edge]:
    """Evaluate bucket and bounded object permissions from one account scan."""
    identity_by_bucket: dict[str, list[S3PermissionCandidateRow]] = defaultdict(list)
    for row in identity_rows:
        identity_by_bucket[row.resource_arn].append(row)

    context.lookup.preload_s3_principal_constraint_inputs(context.account_id)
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
                candidate_rows=chain(
                    identity_by_bucket.get(partition.bucket_arn, ()),
                    partition.candidates,
                ),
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
        rows = iter(getattr(shared, route.row_field))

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
