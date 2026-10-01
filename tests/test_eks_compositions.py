from dlt.common import json

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.dispatcher import (
    account_eks_permission_edges,
)
from openhound_aws.permissions.eks_compositions import eks_access_entry_arn
from openhound_aws.permissions.evidence import ConditionEvidence

ACCOUNT_ID = "123456789012"
PRINCIPAL_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
CLUSTER_A_ARN = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/a"
CLUSTER_B_ARN = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/b"
POD_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/pod"
OTHER_POD_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/other-pod"
OTHER_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/other"


def permission_row(
    action: str,
    resource_arn: str,
    *,
    resource_type: str = "eks:cluster",
    conditions: str = "",
    principal_arn: str = PRINCIPAL_ARN,
) -> tuple:
    return (
        principal_arn,
        ACCOUNT_ID,
        action,
        resource_arn,
        ACCOUNT_ID,
        resource_type,
        False,
        conditions,
    )


class Lookup:
    def __init__(self, rows: tuple[tuple, ...]) -> None:
        self.rows = rows

    def role_trusted_services(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str], ...]:
        assert account_id == ACCOUNT_ID
        return (
            (OTHER_ROLE_ARN, "ec2.amazonaws.com"),
            (POD_ROLE_ARN, "pods.eks.amazonaws.com"),
            (OTHER_POD_ROLE_ARN, "pods.eks.amazonaws.com"),
        )


def _condition(statement_id: str) -> str:
    return ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="inline",
        statement_id=statement_id,
        condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
    ).to_json()


def _pass_role_condition(service: str) -> str:
    return ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="inline",
        statement_id="pass-role-service",
        condition={"StringEquals": {"iam:PassedToService": service}},
    ).to_json()


def test_access_entry_requires_both_actions_on_the_same_cluster() -> None:
    rows = (
        permission_row("eks:AssociateAccessPolicy", CLUSTER_A_ARN),
        permission_row("eks:CreateAccessEntry", CLUSTER_A_ARN),
        permission_row("eks:CreateAccessEntry", CLUSTER_B_ARN),
    )

    edges = list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows))

    assert [(edge.kind, edge.end.value) for edge in edges] == [
        (ek.CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY, CLUSTER_A_ARN),
    ]
    assert edges[0].properties.authorization_targets == (
        f"{CLUSTER_A_ARN},{eks_access_entry_arn(CLUSTER_A_ARN)}"
    )
    assert edges[0].properties.authorization_actions == (
        "eks:CreateAccessEntry,eks:AssociateAccessPolicy"
    )
    assert edges[0].properties.cluster_arns is None
    components = json.loads(edges[0].properties.composite_components)
    assert {component["action"] for component in components} == {
        "eks:CreateAccessEntry",
        "eks:AssociateAccessPolicy",
    }
    assert all(component["target_arn"] == CLUSTER_A_ARN for component in components)


def test_access_entry_preserves_required_condition_paths() -> None:
    rows = (
        permission_row(
            "eks:AssociateAccessPolicy",
            CLUSTER_A_ARN,
            conditions=_condition("associate"),
        ),
        permission_row(
            "eks:CreateAccessEntry",
            CLUSTER_A_ARN,
            conditions=_condition("create"),
        ),
    )

    edge = next(iter(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)))
    evidence = ConditionEvidence.from_json(edge.properties.conditions)
    statement_ids = {
        alternative.statement_id
        for path in evidence.any_of
        for scope in path.all_of
        for alternative in scope.alternatives
    }

    assert statement_ids == {"associate", "create"}
    assert len(evidence.any_of) == 1
    assert len(evidence.any_of[0].all_of) == 2


def test_pod_identity_targets_only_roles_trusting_the_pod_service() -> None:
    rows = (
        permission_row(
            "eks:CreatePodIdentityAssociation",
            CLUSTER_A_ARN,
        ),
        permission_row(
            "iam:PassRole",
            POD_ROLE_ARN,
            resource_type="iam:role",
            conditions=_pass_role_condition("pods.eks.amazonaws.com"),
        ),
    )

    edges = list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows))

    assert [(edge.kind, edge.end.value) for edge in edges] == [
        (ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION, POD_ROLE_ARN),
    ]
    assert edges[0].properties.authorization_targets == CLUSTER_A_ARN
    assert edges[0].properties.authorization_actions == (
        "eks:CreatePodIdentityAssociation,iam:PassRole"
    )
    assert json.loads(edges[0].properties.cluster_arns) == [CLUSTER_A_ARN]


def test_pod_identity_requires_pass_role() -> None:
    rows = (permission_row("eks:CreatePodIdentityAssociation", CLUSTER_A_ARN),)

    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)) == []


def test_pod_identity_serializes_all_authorized_clusters() -> None:
    rows = (
        permission_row("eks:CreatePodIdentityAssociation", CLUSTER_B_ARN),
        permission_row("eks:CreatePodIdentityAssociation", CLUSTER_A_ARN),
        permission_row("iam:PassRole", POD_ROLE_ARN, resource_type="iam:role"),
    )

    edge = next(iter(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)))

    assert json.loads(edge.properties.cluster_arns) == [
        CLUSTER_A_ARN,
        CLUSTER_B_ARN,
    ]


def test_pod_identity_pass_role_on_one_role_does_not_authorize_another() -> None:
    rows = (
        permission_row("eks:CreatePodIdentityAssociation", CLUSTER_A_ARN),
        permission_row("iam:PassRole", POD_ROLE_ARN, resource_type="iam:role"),
    )

    edges = list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows))

    assert [edge.end.value for edge in edges] == [POD_ROLE_ARN]


def test_pod_identity_deduplicates_wildcard_and_service_trust() -> None:
    class WildcardLookup(Lookup):
        def role_trusted_services(
            self,
            account_id: str,
        ) -> tuple[tuple[str, str], ...]:
            assert account_id == ACCOUNT_ID
            return (
                (POD_ROLE_ARN, "*"),
                (POD_ROLE_ARN, "pods.eks.amazonaws.com"),
            )

    rows = (
        permission_row(
            "eks:CreatePodIdentityAssociation",
            CLUSTER_A_ARN,
        ),
        permission_row("iam:PassRole", POD_ROLE_ARN, resource_type="iam:role"),
    )

    edges = list(
        account_eks_permission_edges(ACCOUNT_ID, WildcardLookup(rows), rows)
    )

    assert [(edge.kind, edge.end.value) for edge in edges] == [
        (ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION, POD_ROLE_ARN),
    ]


def test_pod_identity_excludes_the_source_role_as_a_target() -> None:
    rows = (
        permission_row(
            "eks:CreatePodIdentityAssociation",
            CLUSTER_A_ARN,
            principal_arn=POD_ROLE_ARN,
        ),
        permission_row(
            "iam:PassRole",
            POD_ROLE_ARN,
            resource_type="iam:role",
            principal_arn=POD_ROLE_ARN,
        ),
    )

    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)) == []


def test_pod_identity_requires_pass_role_on_the_target_role() -> None:
    rows = (
        permission_row("eks:CreatePodIdentityAssociation", CLUSTER_A_ARN),
        permission_row("iam:PassRole", OTHER_ROLE_ARN, resource_type="iam:role"),
    )

    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)) == []


def test_pod_identity_requires_pass_role_to_the_pod_identity_service() -> None:
    rows = (
        permission_row("eks:CreatePodIdentityAssociation", CLUSTER_A_ARN),
        permission_row(
            "iam:PassRole",
            POD_ROLE_ARN,
            resource_type="iam:role",
            conditions=_pass_role_condition("ec2.amazonaws.com"),
        ),
    )

    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)) == []


def test_eks_compositions_ignore_non_user_and_non_role_principals() -> None:
    root_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    rows = (
        permission_row(
            "eks:CreateNodegroup",
            CLUSTER_A_ARN,
            principal_arn=root_arn,
        ),
    )

    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows)) == []


def test_nodegroup_collapses_cluster_alternatives_to_one_account_edge() -> None:
    rows = (
        permission_row(
            "eks:CreateNodegroup",
            CLUSTER_A_ARN,
            conditions=_condition("cluster-a"),
        ),
        permission_row(
            "eks:CreateNodegroup",
            CLUSTER_B_ARN,
            conditions=_condition("cluster-b"),
        ),
    )

    edges = list(account_eks_permission_edges(ACCOUNT_ID, Lookup(rows), rows))

    assert [(edge.kind, edge.end.value) for edge in edges] == [
        (ek.CAN_CREATE_EKS_NODEGROUP, account_node_id(ACCOUNT_ID)),
    ]
    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    assert len(evidence.any_of) == 2
    assert edges[0].properties.authorization_targets == (
        f"{CLUSTER_A_ARN},{CLUSTER_B_ARN}"
    )
    assert edges[0].properties.cluster_arns is None


def test_nodegroup_emits_nothing_without_an_authorized_collected_cluster() -> None:
    assert list(account_eks_permission_edges(ACCOUNT_ID, Lookup(()), ())) == []
