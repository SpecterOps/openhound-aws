from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase

from dlt.common import json

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import EdgeDef  # type: ignore[import-untyped]

from openhound_aws.graph import (
    Edge,
    EdgePath,
    PermissionEdgeProperties,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permissions.evidence import (
    ConditionEvidence,
    alternative_condition_evidence,
    require_condition_evidence,
)
from openhound_aws.permissions.types import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

ASSOCIATE_ACCESS_POLICY_ACTION = "eks:AssociateAccessPolicy"
CREATE_ACCESS_ENTRY_ACTION = "eks:CreateAccessEntry"
CREATE_NODEGROUP_ACTION = "eks:CreateNodegroup"
CREATE_POD_IDENTITY_ASSOCIATION_ACTION = "eks:CreatePodIdentityAssociation"
PASS_ROLE_ACTION = "iam:PassRole"
POD_IDENTITY_SERVICE = "pods.eks.amazonaws.com"

EKS_COMPOSITION_ACTIONS = frozenset(
    {
        ASSOCIATE_ACCESS_POLICY_ACTION,
        CREATE_ACCESS_ENTRY_ACTION,
        CREATE_NODEGROUP_ACTION,
        CREATE_POD_IDENTITY_ASSOCIATION_ACTION,
    }
)


@dataclass
class EKSAuthorizationEdgeProperties(PermissionEdgeProperties):
    """EKS-only trace metadata for projected capability endpoints.

    Attributes:
        authorization_targets: Resources used to authorize the capability.
        authorization_actions: Actions required to authorize the capability.
        cluster_arns: JSON-encoded EKS clusters on which Pod Identity is authorized.
    """

    authorization_targets: str = ""
    authorization_actions: str = ""
    cluster_arns: str | None = None


@dataclass(frozen=True, slots=True)
class EKSAuthorizationCandidate:
    """An EKS permission candidate plus its concrete authorization request."""

    permission: PermissionEdgeCandidate
    authorization_targets: str
    authorization_actions: str
    cluster_arns: tuple[str, ...] | None = None


def eks_access_entry_arn(cluster_arn: str) -> str:
    """Build the representative access-entry ARN used for authorization."""
    return (
        cluster_arn.replace(":cluster/", ":access-entry/", 1)
        + "/type/principal-id/entry-id"
    )


def eks_permission_edge(candidate: EKSAuthorizationCandidate) -> Edge:
    """Project an EKS capability without widening every permission-edge schema."""
    permission = candidate.permission
    return Edge(
        kind=permission.kind,
        start=EdgePath(value=permission.principal_arn, match_by="id"),
        end=EdgePath(value=permission.resource_arn, match_by="id"),
        properties=EKSAuthorizationEdgeProperties(
            composed=permission.composed,
            is_traversable=permission.traversable,
            conditions=permission.condition_evidence.to_json(),
            has_conditions=bool(permission.condition_evidence),
            authorization_targets=candidate.authorization_targets,
            authorization_actions=candidate.authorization_actions,
            cluster_arns=(
                json.dumps(candidate.cluster_arns)
                if candidate.cluster_arns is not None
                else None
            ),
            composite_components=permission.composite_components,
        ),
    )


def eks_composite_edge_definitions(
    principal_kind: str,
) -> tuple[EdgeDef, ...]:
    """Declare the endpoint contracts for account-owned EKS capabilities."""
    return (
        EdgeDef(
            start=principal_kind,
            end=nk.EKS_CLUSTER,
            kind=ek.CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY,
            description="AWS principal can create and administer an EKS access entry",
        ),
        EdgeDef(
            start=principal_kind,
            end=nk.ROLE,
            kind=ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
            description="AWS principal can associate an EKS Pod Identity role",
        ),
        EdgeDef(
            start=principal_kind,
            end=nk.ACCOUNT,
            kind=ek.CAN_CREATE_EKS_NODEGROUP,
            description="AWS principal can create an EKS managed node group",
        ),
    )


class EKSCompositions:
    """Derive EKS capabilities from one principal's cluster-scoped permissions."""

    def __init__(
        self,
        account_id: str,
        principal_arn: str,
        permissions: tuple[ProvisionalPermission, ...],
        pod_identity_roles: tuple[str, ...],
    ) -> None:
        self.account_id = account_id
        self.principal_arn = principal_arn
        self.permissions = tuple(
            permission
            for permission in permissions
            if permission.action in EKS_COMPOSITION_ACTIONS
            and permission.resource_account_id == account_id
            and permission.resource_type == "eks:cluster"
        )
        self.pass_role_permissions = tuple(
            permission
            for permission in permissions
            if permission.action == PASS_ROLE_ACTION
            and permission.resource_type == "iam:role"
            and permission.resource_account_id in (None, account_id)
        )
        self.pod_identity_roles = pod_identity_roles

    @staticmethod
    def _evidence(
        permissions: Iterable[ProvisionalPermission],
    ) -> ConditionEvidence:
        return alternative_condition_evidence(
            permission.condition_evidence for permission in permissions
        )

    def _by_action_and_cluster(
        self,
    ) -> dict[str, dict[str, tuple[ProvisionalPermission, ...]]]:
        grouped: dict[
            str,
            dict[str, list[ProvisionalPermission]],
        ] = defaultdict(lambda: defaultdict(list))
        for permission in self.permissions:
            grouped[permission.action][permission.resource_arn].append(permission)
        return {
            action: {
                cluster_arn: tuple(cluster_permissions)
                for cluster_arn, cluster_permissions in clusters.items()
            }
            for action, clusters in grouped.items()
        }

    @property
    def permission_candidates(self) -> Iterator[EKSAuthorizationCandidate]:
        by_action = self._by_action_and_cluster()
        create_access = by_action.get(CREATE_ACCESS_ENTRY_ACTION, {})
        associate_access = by_action.get(ASSOCIATE_ACCESS_POLICY_ACTION, {})
        pod_identity = by_action.get(CREATE_POD_IDENTITY_ASSOCIATION_ACTION, {})
        nodegroup = by_action.get(CREATE_NODEGROUP_ACTION, {})

        for cluster_arn in sorted(create_access.keys() & associate_access.keys()):
            yield EKSAuthorizationCandidate(
                permission=PermissionEdgeCandidate(
                    principal_arn=self.principal_arn,
                    resource_arn=cluster_arn,
                    resource_type="eks:cluster",
                    kind=ek.CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY,
                    condition_evidence=require_condition_evidence(
                        (
                            self._evidence(create_access[cluster_arn]),
                            self._evidence(associate_access[cluster_arn]),
                        )
                    ),
                    composed=True,
                    traversable=True,
                    composite_components=json.dumps(
                        [
                            {
                                "action": permission.action,
                                "source_arn": permission.principal_arn,
                                "target_arn": permission.resource_arn,
                                "granting_policy_sources": list(
                                    permission.allow_sources
                                ),
                                "conditions": json.loads(
                                    permission.condition_evidence.to_json() or "[]"
                                ),
                            }
                            for permission in (
                                *create_access[cluster_arn],
                                *associate_access[cluster_arn],
                            )
                        ]
                    ),
                ),
                authorization_targets=(
                    f"{cluster_arn},{eks_access_entry_arn(cluster_arn)}"
                ),
                authorization_actions=(
                    f"{CREATE_ACCESS_ENTRY_ACTION},{ASSOCIATE_ACCESS_POLICY_ACTION}"
                ),
            )

        if pod_identity:
            cluster_evidence = self._evidence(
                permission
                for cluster_permissions in pod_identity.values()
                for permission in cluster_permissions
            )
            authorization_targets = ",".join(sorted(pod_identity))
            for role_arn in self.pod_identity_roles:
                if role_arn == self.principal_arn:
                    continue
                pass_role_permissions = tuple(
                    permission
                    for permission in self.pass_role_permissions
                    if fnmatchcase(role_arn, permission.resource_arn)
                    and permission.condition_evidence.allows(
                        EvaluationContext(passed_to_service=POD_IDENTITY_SERVICE)
                    )
                )
                if not pass_role_permissions:
                    continue
                yield EKSAuthorizationCandidate(
                    permission=PermissionEdgeCandidate(
                        principal_arn=self.principal_arn,
                        resource_arn=role_arn,
                        resource_type="iam:role",
                        kind=ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
                        condition_evidence=require_condition_evidence(
                            (
                                cluster_evidence,
                                self._evidence(pass_role_permissions),
                            )
                        ),
                        traversable=True,
                    ),
                    authorization_targets=authorization_targets,
                    authorization_actions=(
                        f"{CREATE_POD_IDENTITY_ASSOCIATION_ACTION},{PASS_ROLE_ACTION}"
                    ),
                    cluster_arns=tuple(sorted(pod_identity)),
                )

        if nodegroup:
            yield EKSAuthorizationCandidate(
                permission=PermissionEdgeCandidate(
                    principal_arn=self.principal_arn,
                    resource_arn=account_node_id(self.account_id),
                    resource_type="aws:account",
                    kind=ek.CAN_CREATE_EKS_NODEGROUP,
                    condition_evidence=self._evidence(
                        permission
                        for cluster_permissions in nodegroup.values()
                        for permission in cluster_permissions
                    ),
                ),
                authorization_targets=",".join(sorted(nodegroup)),
                authorization_actions=CREATE_NODEGROUP_ACTION,
            )
