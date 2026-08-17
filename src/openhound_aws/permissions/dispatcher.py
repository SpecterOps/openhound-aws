import json
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from functools import cache
from heapq import merge
from itertools import chain, groupby
from typing import TYPE_CHECKING, ClassVar, Protocol

from openhound.core.asset import EdgeDef

from openhound_aws.graph import Edge
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
from openhound_aws.permissions.conversion_evaluation import (
    AccountIdentityPermissionRows,
)
from openhound_aws.permissions.definitions import PermissionEvaluationOwner
from openhound_aws.permissions.ec2_permissions import (
    EC2_PERMISSION_ACTIONS,
    EC2InstancePermissions,
)
from openhound_aws.permissions.edges import (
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
    KMSPermissions,
)
from openhound_aws.permissions.lambda_permissions import LambdaPermissions
from openhound_aws.permissions.principal_compositions import (
    PrincipalCompositions,
    principal_composite_edge_definitions,
)
from openhound_aws.permissions.principal_evaluation import (
    ROLE_SELF_PERMISSION_ACTIONS,
    USER_SELF_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.role_permissions import (
    ROLE_PERMISSION_ACTIONS,
    RolePermissions,
)
from openhound_aws.permissions.s3_permissions import (
    S3AuthorizationContext,
    S3Permissions,
)
from openhound_aws.permissions.ssm_permissions import (
    SSM_PARAMETER_PERMISSION_ACTIONS,
    SSMParameterPermissions,
)
from openhound_aws.permissions.types import (
    DirectGrantPermissionRow,
    ProvisionalPermission,
    S3PermissionCandidateRow,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES = ("lambda:function",)
ACCOUNT_S3_FAST_RESOURCE_TYPES = ("s3:bucket",)


@dataclass(slots=True)
class AccountKMSContext:
    """KMS evaluators and identifier aliases shared within one account pass."""

    evaluators_by_arn: dict[str, KMSPermissions]
    evaluators_by_identifier: dict[str, KMSPermissions]


class IdentityFinalTargetModel(Protocol):
    resource_type: ClassVar[str]

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]: ...


@cache
def identity_final_target_models() -> dict[str, type[IdentityFinalTargetModel]]:
    """Return target models supported by account-owned permission transport."""
    from openhound_aws.models.account import Account
    from openhound_aws.models.cloudformation import (
        CloudFormationStack,
        CloudFormationStackSet,
    )
    from openhound_aws.models.ec2_instance import EC2Instance
    from openhound_aws.models.group import Group
    from openhound_aws.models.lambda_function import LambdaFunction
    from openhound_aws.models.oidc_provider import OIDCProvider
    from openhound_aws.models.policy import Policy
    from openhound_aws.models.role import Role
    from openhound_aws.models.saml_provider import SAMLProvider
    from openhound_aws.models.ssm import SSMParameter
    from openhound_aws.models.user import User

    models: tuple[type[IdentityFinalTargetModel], ...] = (
        Account,
        CloudFormationStack,
        CloudFormationStackSet,
        EC2Instance,
        Group,
        LambdaFunction,
        OIDCProvider,
        Policy,
        Role,
        SAMLProvider,
        SSMParameter,
        User,
    )
    return {model.resource_type: model for model in models}


@cache
def account_final_target_models() -> dict[str, type[IdentityFinalTargetModel]]:
    """Return every target model supported by account-owned transport."""
    from openhound_aws.models.s3_bucket import S3Bucket

    models = dict(identity_final_target_models())
    models[S3Bucket.resource_type] = S3Bucket
    return models


@cache
def account_final_permission_edge_definitions() -> tuple[EdgeDef, ...]:
    """Declare every permission edge transported by the Account asset."""
    actions_by_resource_type: dict[str, set[str]] = {}
    account_transport_resource_types = {
        *ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES,
        *ACCOUNT_S3_FAST_RESOURCE_TYPES,
    }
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
                definition.evaluation_owner != PermissionEvaluationOwner.IDENTITY_FINAL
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


def account_final_permission_edges(
    principal_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple] | None = None,
) -> Iterator[Edge]:
    """Route one account's finalized permissions to their target models."""
    if rows is not None:
        direct_rows = lookup.iter_final_direct_grant_permissions_for_account(
            principal_account_id,
            resource_types=ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES,
        )
        rows = merge(
            rows,
            direct_rows,
            key=lambda row: (row[0], row[5], row[3], row[2]),
        )
    else:
        rows = lookup.iter_final_permissions_for_account(
            principal_account_id,
            direct_resource_types=ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES,
        )
    yield from _dispatch_final_permissions(
        rows,
        account_final_target_models(),
    )


def account_principal_permission_edges(
    principal_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple] | None = None,
) -> Iterator[Edge]:
    """Generate STS-self and composite edges from one account-scoped stream."""
    if rows is None:
        rows = lookup.iter_principal_evaluation_permissions_for_account(
            principal_account_id
        )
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

        scope = Permissions(principal_arn, lookup, self_actions)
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
            lookup,
            principal_arn,
            permissions,
        )
        for candidate in compositions.permission_candidates:
            yield permission_edge(candidate)


def account_eks_permission_edges(
    principal_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple] | None = None,
) -> Iterator[Edge]:
    """Compose EKS capabilities from one account-scoped permission stream."""
    trusted_roles: tuple[str, ...] | None = None
    if rows is None:
        rows = lookup.iter_eks_composition_permissions_for_account(
            principal_account_id
        )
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


def account_role_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple] | None = None,
) -> Iterator[Edge]:
    """Evaluate role trust intersections from one account-scoped role stream."""
    identity_rows = (
        (row, False)
        for row in (
            rows
            if rows is not None
            else lookup.iter_role_resource_model_permissions_for_account(
                resource_account_id
            )
        )
    )
    direct_lookup = getattr(
        lookup,
        "iter_role_direct_grant_permissions_for_account",
        None,
    )
    direct_rows = (
        ((row, True) for row in direct_lookup(resource_account_id))
        if callable(direct_lookup)
        else ()
    )
    rows = merge(
        identity_rows,
        direct_rows,
        key=lambda item: (
            _resource_arn(item[0]),
            item[0][2] if isinstance(item[0], tuple) else item[0].action,
            _principal_arn(item[0]),
        ),
    )
    for resource_arn, tagged_rows in groupby(
        rows,
        key=lambda item: _resource_arn(item[0]),
    ):
        permission_rows: list[tuple | ProvisionalPermission] = []
        direct_permission_rows: list[tuple | DirectGrantPermissionRow] = []
        for row, is_direct in tagged_rows:
            if is_direct:
                direct_permission_rows.append(row)
            else:
                permission_rows.append(row)

        permissions = RolePermissions(
            resource_arn,
            resource_account_id,
            "iam:role",
            lookup,
            permission_rows,
        )
        direct_permissions = (
            permission
            for row in direct_permission_rows
            if (permission := permissions.evaluate_direct_grant_row(row)) is not None
        )
        evaluated_permissions = chain(
            permissions._evaluate_permissions(), direct_permissions
        )
        for candidate in permissions.project(evaluated_permissions):
            yield permission_edge(candidate)


def account_kms_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple] | None = None,
    context: AccountKMSContext | None = None,
) -> Iterator[Edge]:
    """Evaluate KMS permissions from one account-scoped streaming transport."""
    if context is None:
        required_lookups = (
            "iter_kms_key_managers_for_account",
            "iter_kms_resource_policy_statements_for_account",
            "iter_kms_resource_model_permissions_for_account",
            "iter_kms_direct_grant_permissions_for_account",
        )
        if not all(
            callable(getattr(lookup, method_name, None))
            for method_name in required_lookups
        ):
            return
        identity_rows = (
            rows
            if rows is not None
            else lookup.iter_kms_resource_model_permissions_for_account(
                resource_account_id
            )
        )
        context = build_account_kms_context(
            resource_account_id,
            lookup,
            identity_rows,
        )
    for resource_arn in sorted(context.evaluators_by_arn):
        for candidate in context.evaluators_by_arn[
            resource_arn
        ].permission_candidates:
            yield permission_edge(candidate)


def build_account_kms_context(
    resource_account_id: str,
    lookup: "AWSLookup",
    identity_rows: Iterable[tuple],
) -> AccountKMSContext:
    """Load and compile each account KMS key exactly once."""
    identity_by_key: dict[str, list[tuple]] = defaultdict(list)
    for row in identity_rows:
        identity_by_key[_resource_arn(row)].append(row)
    direct_by_key: dict[str, list[tuple]] = defaultdict(list)
    for row in lookup.iter_kms_direct_grant_permissions_for_account(
        resource_account_id
    ):
        direct_by_key[_resource_arn(row)].append(row)
    statements_by_key: dict[str, list[tuple]] = defaultdict(list)
    for row in lookup.iter_kms_resource_policy_statements_for_account(
        resource_account_id
    ):
        statements_by_key[row[2]].append(row)

    evaluation_context_lookup = getattr(
        lookup,
        "iter_kms_evaluation_contexts_for_account",
        None,
    )
    if callable(evaluation_context_lookup):
        key_contexts = tuple(evaluation_context_lookup(resource_account_id))
    else:
        resolution_context_lookup = getattr(
            lookup,
            "iter_kms_resolution_contexts_for_account",
            None,
        )
        if callable(resolution_context_lookup):
            key_contexts = tuple(
                (*row, None) for row in resolution_context_lookup(resource_account_id)
            )
        else:
            key_contexts = tuple(
                (resource_arn, None, key_manager, "[]", None)
                for resource_arn, key_manager in (
                    lookup.iter_kms_key_managers_for_account(resource_account_id)
                )
            )

    known_key_arns = {row[0] for row in key_contexts}
    key_contexts = (*key_contexts, *(
        (key_arn, None, None, "[]", None)
        for key_arn in sorted({*identity_by_key, *direct_by_key} - known_key_arns)
    ))

    evaluators_by_arn: dict[str, KMSPermissions] = {}
    evaluators_by_identifier: dict[str, KMSPermissions] = {}
    for key_arn, key_id, key_manager, aliases_json, key_state in key_contexts:
        evaluator = KMSPermissions(
            key_arn,
            resource_account_id,
            "kms:key",
            key_manager,
            [],
            lookup,
            permission_rows=identity_by_key.get(key_arn, ()),
            direct_permission_rows=direct_by_key.get(key_arn, ()),
            statement_rows=statements_by_key.get(key_arn, ()),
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


def account_lambda_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Evaluate all Lambda resource-policy permissions from account streams."""
    identity_by_function: dict[str, list[tuple]] = defaultdict(list)
    for row in rows:
        identity_by_function[_resource_arn(row)].append(row)
    statements_by_function: dict[str, list[tuple]] = defaultdict(list)
    for row in lookup.iter_resource_policy_statements_for_account(
        resource_account_id,
        resource_types=("lambda:function",),
    ):
        statements_by_function[row[2]].append(row)
    direct_by_function: dict[str, list[tuple]] = defaultdict(list)
    for row in lookup.iter_direct_grant_permissions_for_account(
        resource_account_id,
        resource_types=("lambda:function",),
    ):
        direct_by_function[row[3]].append(row)

    resource_arns = sorted(
        {
            *identity_by_function,
            *statements_by_function,
            *direct_by_function,
        }
    )
    for resource_arn in resource_arns:
        permissions = LambdaPermissions(
            resource_arn,
            resource_account_id,
            "lambda:function",
            lookup,
            statement_rows=statements_by_function.get(resource_arn, ()),
            permission_rows=identity_by_function.get(resource_arn, ()),
            direct_permission_rows=direct_by_function.get(resource_arn, ()),
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


def account_ec2_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    """Evaluate state-dependent EC2 permissions from one account stream."""
    contexts = {
        resource_arn: (region, json.loads(resource_context), is_ssm_managed)
        for resource_arn, _, region, resource_context, is_ssm_managed in (
            lookup.iter_resource_permission_contexts_for_account(
                resource_account_id,
                resource_types=("ec2:instance",),
            )
        )
    }
    for resource_arn, permission_rows in groupby(rows, key=_resource_arn):
        context = contexts.get(resource_arn)
        if context is None:
            continue
        region, instance, is_ssm_managed = context
        root_device_name = instance.get("RootDeviceName")
        has_ebs_root_volume = any(
            mapping.get("DeviceName") == root_device_name
            and isinstance(mapping.get("Ebs"), dict)
            and bool(mapping["Ebs"].get("VolumeId"))
            for mapping in instance.get("BlockDeviceMappings") or ()
        )
        permissions = EC2InstancePermissions(
            resource_arn,
            resource_account_id,
            region,
            instance["InstanceId"],
            has_ebs_root_volume,
            lookup,
            permission_rows=tuple(permission_rows),
            is_ssm_managed=is_ssm_managed,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


def account_ssm_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    rows: Iterable[tuple],
    kms_context: AccountKMSContext,
) -> Iterator[Edge]:
    """Evaluate SSM data access with account-batched KMS prerequisites."""
    contexts = {
        resource_arn: (region, json.loads(resource_context))
        for resource_arn, _, region, resource_context, _ in (
            lookup.iter_resource_permission_contexts_for_account(
                resource_account_id,
                resource_types=("ssm:parameter",),
            )
        )
    }
    for resource_arn, permission_rows in groupby(rows, key=_resource_arn):
        context = contexts.get(resource_arn)
        if context is None:
            continue
        region, parameter = context
        permissions = SSMParameterPermissions(
            resource_arn,
            resource_account_id,
            "ssm:parameter",
            region,
            parameter.get("Type"),
            parameter.get("KeyId"),
            lookup,
            permission_rows=tuple(permission_rows),
            kms_permissions=kms_context.evaluators_by_identifier,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


def account_s3_permission_edges(
    resource_account_id: str,
    lookup: "AWSLookup",
    identity_rows: Iterable[S3PermissionCandidateRow],
) -> Iterator[Edge]:
    """Evaluate bucket and bounded object permissions from one account scan."""
    partition_lookup = getattr(
        lookup,
        "iter_s3_conversion_partitions_for_account",
        None,
    )
    if not callable(partition_lookup):
        return

    identity_by_bucket: dict[str, list[S3PermissionCandidateRow]] = defaultdict(list)
    for row in identity_rows:
        identity_by_bucket[row.resource_arn].append(row)

    preload_constraints = getattr(
        lookup,
        "preload_s3_principal_constraint_inputs",
        None,
    )
    if callable(preload_constraints):
        preload_constraints(resource_account_id)
    account_principals = getattr(lookup, "iam_principals_for_account", None)
    iam_principals = tuple(
        account_principals(resource_account_id)
        if callable(account_principals)
        else (
            principal
            for principal in lookup.iam_principals()
            if principal[1] == resource_account_id
        )
    )
    current_bucket: str | None = None
    evaluator: S3Permissions | None = None
    covered_namespace_capabilities: set[tuple[str, str]] = set()
    for partition in partition_lookup(resource_account_id):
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
                lookup,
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


def account_permission_edges(
    account_id: str,
    lookup: "AWSLookup",
) -> Iterator[Edge]:
    """Generate every account permission family from one shared evaluation."""
    shared_lookup = getattr(lookup, "account_identity_permission_rows", None)
    shared: AccountIdentityPermissionRows | None = (
        shared_lookup(account_id) if callable(shared_lookup) else None
    )
    if shared is None:
        yield from account_final_permission_edges(account_id, lookup)
        yield from account_principal_permission_edges(account_id, lookup)
        yield from account_eks_permission_edges(account_id, lookup)
        yield from account_role_permission_edges(account_id, lookup)
        yield from account_kms_permission_edges(account_id, lookup)
        return

    yield from account_final_permission_edges(
        account_id,
        lookup,
        iter(shared.identity_final),
    )
    yield from account_principal_permission_edges(
        account_id,
        lookup,
        iter(shared.principal),
    )
    yield from account_eks_permission_edges(
        account_id,
        lookup,
        iter(shared.eks),
    )
    yield from account_role_permission_edges(
        account_id,
        lookup,
        iter(shared.role),
    )
    kms_context = build_account_kms_context(
        account_id,
        lookup,
        iter(shared.kms),
    )
    yield from account_kms_permission_edges(
        account_id,
        lookup,
        context=kms_context,
    )
    yield from account_lambda_permission_edges(
        account_id,
        lookup,
        iter(shared.lambda_),
    )
    yield from account_ec2_permission_edges(
        account_id,
        lookup,
        iter(shared.ec2),
    )
    yield from account_ssm_permission_edges(
        account_id,
        lookup,
        iter(shared.ssm),
        kms_context,
    )
    yield from account_s3_permission_edges(
        account_id,
        lookup,
        iter(shared.s3),
    )


def _principal_arn(row: tuple | ProvisionalPermission) -> str:
    return row[0] if isinstance(row, tuple) else row.principal_arn


def _resource_arn(row: tuple | ProvisionalPermission) -> str:
    return row[3] if isinstance(row, tuple) else row.resource_arn


def _permission_endpoint(row: tuple) -> tuple[str, str, str]:
    return row[0], row[5], row[3]


def _dispatch_final_permissions(
    rows: Iterable[tuple],
    models: dict[str, type[IdentityFinalTargetModel]],
) -> Iterator[Edge]:
    """Group finalized facts by principal and graph target before projection."""
    for (_, resource_type, _), endpoint_rows in groupby(
        rows,
        key=_permission_endpoint,
    ):
        model = models.get(resource_type)
        if model is None:
            raise ValueError(
                f"No account-final target model registered for '{resource_type}'"
            )
        yield from model.identity_final_permission_edges(endpoint_rows)
