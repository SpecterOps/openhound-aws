from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import replace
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
from openhound_aws.permissions.definitions import PermissionEvaluationOwner
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.eks_compositions import (
    CREATE_POD_IDENTITY_ASSOCIATION_ACTION,
    EKSCompositions,
    POD_IDENTITY_SERVICE,
    eks_composite_edge_definitions,
    eks_permission_edge,
)
from openhound_aws.permissions.principal_compositions import (
    PrincipalCompositions,
    principal_composite_edge_definitions,
)
from openhound_aws.permissions.principal_evaluation import (
    ROLE_SELF_PERMISSION_ACTIONS,
    USER_SELF_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.kms_permissions import (
    KMS_PERMISSION_ACTIONS,
    KMSPermissions,
)
from openhound_aws.permissions.role_permissions import (
    ROLE_PERMISSION_ACTIONS,
    RolePermissions,
)
from openhound_aws.permissions.types import (
    DirectGrantPermissionRow,
    EvaluatedPermission,
    ProvisionalPermission,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES = ("lambda:function",)
ACCOUNT_S3_FAST_RESOURCE_TYPES = ("s3:bucket",)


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
) -> Iterator[Edge]:
    """Route one account's finalized permissions to their target models."""
    yield from _dispatch_final_permissions(
        lookup.iter_final_permissions_for_account(
            principal_account_id,
            direct_resource_types=ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES,
        ),
        account_final_target_models(),
    )


def account_principal_permission_edges(
    principal_account_id: str,
    lookup: "AWSLookup",
) -> Iterator[Edge]:
    """Generate STS-self and composite edges from one account-scoped stream."""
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
) -> Iterator[Edge]:
    """Compose EKS capabilities from one account-scoped permission stream."""
    trusted_roles: tuple[str, ...] | None = None
    rows = lookup.iter_eks_composition_permissions_for_account(principal_account_id)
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
) -> Iterator[Edge]:
    """Evaluate role trust intersections from one account-scoped role stream."""
    identity_rows = (
        (row, False)
        for row in lookup.iter_role_resource_model_permissions_for_account(
            resource_account_id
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
) -> Iterator[Edge]:
    """Evaluate KMS permissions from one account-scoped streaming transport."""
    required_lookups = (
        "iter_kms_key_managers_for_account",
        "iter_kms_resource_policy_statements_for_account",
        "iter_kms_resource_model_permissions_for_account",
        "iter_kms_direct_grant_permissions_for_account",
    )
    if not all(
        callable(getattr(lookup, method_name, None)) for method_name in required_lookups
    ):
        return

    key_context_lookup = getattr(
        lookup,
        "iter_kms_key_contexts_for_account",
        None,
    )
    if callable(key_context_lookup):
        key_contexts = {
            resource_arn: (key_manager, key_state)
            for resource_arn, key_manager, key_state in key_context_lookup(
                resource_account_id
            )
        }
    else:
        key_contexts = {
            resource_arn: (key_manager, None)
            for resource_arn, key_manager in lookup.iter_kms_key_managers_for_account(
                resource_account_id
            )
        }
    statements_by_key: dict[str, list[tuple]] = defaultdict(list)
    for row in lookup.iter_kms_resource_policy_statements_for_account(
        resource_account_id
    ):
        statements_by_key[row[2]].append(row)

    identity_rows = (
        (row, False)
        for row in lookup.iter_kms_resource_model_permissions_for_account(
            resource_account_id
        )
    )
    direct_rows = (
        (row, True)
        for row in lookup.iter_kms_direct_grant_permissions_for_account(
            resource_account_id
        )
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
        direct_permission_rows: list[tuple | EvaluatedPermission] = []
        for row, is_direct in tagged_rows:
            if is_direct:
                direct_permission_rows.append(row)
            else:
                permission_rows.append(row)

        key_manager, key_state = key_contexts.get(resource_arn, (None, None))
        permissions = KMSPermissions(
            resource_arn,
            resource_account_id,
            "kms:key",
            key_manager,
            [],
            lookup,
            permission_rows=permission_rows,
            direct_permission_rows=direct_permission_rows,
            statement_rows=statements_by_key.get(resource_arn, ()),
            key_state=key_state,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)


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
