import json
from functools import lru_cache

import pytest

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions import principal_compositions
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.eks_compositions import EKS_COMPOSITION_ACTIONS
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.pass_role import (
    PASS_ROLE_EVALUATION_ACTIONS,
    PASS_ROLE_PATHS,
    PassRoleCompositions,
)
from openhound_aws.permissions.principal_compositions import PrincipalCompositions
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.types import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

ACCOUNT_ID = "123456789012"
PRINCIPAL_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
SERVICE_LINKED_ROLE_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:role/aws-service-role/"
    "access-analyzer.amazonaws.com/AWSServiceRoleForAccessAnalyzer"
)
POLICY_ARN = f"arn:aws:iam::{ACCOUNT_ID}:policy/target"


def test_principal_evaluation_action_inventory_covers_composite_inputs() -> None:
    expected = (
        principal_compositions.SELF_POLICY_ACTIONS
        | principal_compositions.ROLE_CONTROL_ACTIONS
        | principal_compositions.ROLE_REPERMISSION_ACTIONS
        | principal_compositions.USER_CONTROL_ACTIONS
        | principal_compositions.USER_REPERMISSION_ACTIONS
        | {
            "iam:CreateOpenIDConnectProvider",
            "iam:CreatePolicyVersion",
            "iam:CreateRole",
            "iam:CreateSAMLProvider",
            "iam:CreateUser",
            "iam:PassRole",
            "iam:UpdateAssumeRolePolicy",
            "sts:AssumeRole",
            "sts:GetFederationToken",
            "sts:GetSessionToken",
        }
        | {
            action
            for actions in principal_compositions.ADMIN_ROLE_SERVICE_ACTIONS.values()
            for action in actions
        }
        | {action for path in PASS_ROLE_PATHS for action in path.required_actions}
        | EKS_COMPOSITION_ACTIONS
    )

    assert PRINCIPAL_EVALUATION_ACTIONS == expected
    assert PASS_ROLE_EVALUATION_ACTIONS == {
        "iam:PassRole",
        "iam:UpdateAssumeRolePolicy",
        *(action for path in PASS_ROLE_PATHS for action in path.required_actions),
    }


class PrincipalLookup:
    def __init__(
        self,
        attachments: dict[str, frozenset[str]] | None = None,
        boundaries: frozenset[str] = frozenset(),
        trusted_services: dict[str, frozenset[str]] | None = None,
    ) -> None:
        self.attachments = attachments or {}
        self.boundaries = boundaries
        self.trusted_services = trusted_services or {}

    def principal_policy_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return (
            *(
                ("attachment", policy_arn, principal_arn)
                for policy_arn, principals in self.attachments.items()
                for principal_arn in principals
            ),
            *(
                (
                    "boundary",
                    f"arn:aws:iam::{ACCOUNT_ID}:policy/boundary",
                    principal_arn,
                )
                for principal_arn in self.boundaries
            ),
        )

    def role_trusted_services(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str], ...]:
        return tuple(
            (role_arn, service)
            for role_arn, services in self.trusted_services.items()
            for service in services
        )


class RoleBoundaryLookup(PrincipalLookup):
    def __init__(self, policy_document: str) -> None:
        super().__init__(boundaries=frozenset({ROLE_ARN}))
        self._boundary_policy_document = policy_document

    def permission_boundary(self, principal_arn: str) -> str | None:
        return POLICY_ARN if principal_arn == ROLE_ARN else None

    def policy_document(self, policy_arn: str) -> str | None:
        return self._boundary_policy_document if policy_arn == POLICY_ARN else None

    def principal_condition_values(self, principal_arn: str) -> tuple:
        return (ACCOUNT_ID, "role", "target", None, None, None, None, None)

    def account_organization(self, account_id: str) -> None:
        return None


class BatchedRoleTrustLookup(PrincipalLookup):
    """Model the production account-batched trusted-service lookup."""

    def __init__(self) -> None:
        super().__init__()
        self.trust_loads = 0
        self.role_arns: tuple[str, ...] = ()
        self._cached_trust_rows = lru_cache(maxsize=2)(self._load_trust_rows)

    def _load_trust_rows(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str], ...]:
        self.trust_loads += 1
        return tuple((role_arn, "lambda.amazonaws.com") for role_arn in self.role_arns)

    def role_trusted_services(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str], ...]:
        return self._cached_trust_rows(account_id)


class BatchedPolicyRelationshipLookup(PrincipalLookup):
    """Model the production account-batched policy relationship lookup."""

    def __init__(self) -> None:
        super().__init__()
        self.relationship_loads = 0
        self.relationships: tuple[tuple[str, str, str], ...] = ()
        self._cached_relationships = lru_cache(maxsize=2)(self._load_relationships)

    def _load_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        self.relationship_loads += 1
        return self.relationships

    def principal_policy_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return self._cached_relationships(account_id)


def _permission(
    action: str,
    resource_arn: str,
    resource_type: str,
    conditions: str = "",
) -> ProvisionalPermission:
    return ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id=ACCOUNT_ID,
        action=action,
        resource_arn=resource_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type=resource_type,
        resource_has_policy=False,
        condition_evidence=ConditionEvidence.from_json(conditions),
    )


def _condition_evidence_json(
    evaluation_scope: str,
    key: str,
    value: str,
) -> str:
    return json.dumps(
        [
            {
                "evaluation_type": "identity",
                "evaluation_scope": evaluation_scope,
                "alternatives": [{"condition": {"StringEquals": {key: value}}}],
            }
        ]
    )


@pytest.mark.parametrize(
    "allow_assume,expected",
    [(False, False), (True, True)],
)
def test_role_boundary_requires_assuming_created_admin_role(
    allow_assume: bool,
    expected: bool,
) -> None:
    actions = ["iam:CreateRole", "iam:PutRolePolicy"]
    if allow_assume:
        actions.append("sts:AssumeRole")
    lookup = RoleBoundaryLookup(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": actions, "Resource": "*"}
                ],
            }
        )
    )

    edges = _edges(
        (
            _permission("sts:AssumeRole", ROLE_ARN, "iam:role"),
            _permission("iam:PutRolePolicy", ROLE_ARN, "iam:role"),
        ),
        lookup,
    )

    assert any(
        edge.kind == ek.CAN_UPDATE_OTHER_POLICY
        and edge.end.value == f"arn:aws:iam::{ACCOUNT_ID}:root"
        for edge in edges
    ) is expected


def _edges(
    permissions: tuple[ProvisionalPermission, ...],
    lookup: PrincipalLookup | None = None,
    *,
    include_pass_role_routes: bool = False,
) -> list:
    compositions = PrincipalCompositions(
        lookup or PrincipalLookup(),
        PRINCIPAL_ARN,
        permissions,
    )
    return [
        permission_edge(candidate)
        for candidate in compositions.permission_candidates
        if include_pass_role_routes
        or candidate.kind not in {path.edge_kind for path in PASS_ROLE_PATHS}
    ]


def _pass_role_stress_permissions(
    principal_arn: str,
    role_arns: tuple[str, ...],
) -> tuple[ProvisionalPermission, ...]:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    return (
        *(
            ProvisionalPermission(
                principal_arn=principal_arn,
                principal_account_id=ACCOUNT_ID,
                action="iam:PassRole",
                resource_arn=role_arn,
                resource_account_id=ACCOUNT_ID,
                resource_type="iam:role",
                resource_has_policy=False,
            )
            for role_arn in role_arns
        ),
        ProvisionalPermission(
            principal_arn=principal_arn,
            principal_account_id=ACCOUNT_ID,
            action="lambda:CreateFunction",
            resource_arn=account_arn,
            resource_account_id=ACCOUNT_ID,
            resource_type="aws:account",
            resource_has_policy=False,
        ),
    )


def _pass_role_stress_edges(
    lookup: BatchedRoleTrustLookup,
    *,
    principal_count: int,
    target_count: int,
) -> list:
    role_arns = tuple(
        f"arn:aws:iam::{ACCOUNT_ID}:role/target-{index}"
        for index in range(target_count)
    )
    lookup.role_arns = role_arns
    edges = []
    for principal_index in range(principal_count):
        principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/operator-{principal_index}"
        compositions = PrincipalCompositions(
            lookup,
            principal_arn,
            _pass_role_stress_permissions(principal_arn, role_arns),
        )
        edges.extend(
            permission_edge(candidate)
            for candidate in compositions.permission_candidates
            if candidate.kind == ek.CAN_PASS_ROLE_TO_SERVICE
        )
    return edges


def test_pass_role_stress_edges_scale_with_principals_and_targets() -> None:
    principal_count = 4
    target_count = 64
    lookup = BatchedRoleTrustLookup()

    edges = _pass_role_stress_edges(
        lookup,
        principal_count=principal_count,
        target_count=target_count,
    )
    lookup_cache = lookup._cached_trust_rows.cache_info()

    assert len(edges) == principal_count * target_count
    assert {edge.kind for edge in edges} == {ek.CAN_PASS_ROLE_TO_SERVICE}
    assert lookup.trust_loads == 1
    assert lookup_cache.misses == 1
    assert lookup_cache.hits == principal_count - 1


def test_pass_role_precomputes_service_path_prerequisites(
    monkeypatch,
) -> None:
    target_count = 64
    role_arns = tuple(
        f"arn:aws:iam::{ACCOUNT_ID}:role/target-{index}"
        for index in range(target_count)
    )
    lookup = BatchedRoleTrustLookup()
    lookup.role_arns = role_arns
    index = principal_compositions.PrincipalPermissionIndex.build(
        _pass_role_stress_permissions(PRINCIPAL_ARN, role_arns)
    )
    compositions = PassRoleCompositions(lookup, PRINCIPAL_ARN, index)
    preferred_calls = 0
    preferred = principal_compositions.PrincipalPermissionIndex.preferred

    def counted_preferred(permissions):
        nonlocal preferred_calls
        preferred_calls += 1
        return preferred(permissions)

    monkeypatch.setattr(
        principal_compositions.PrincipalPermissionIndex,
        "preferred",
        staticmethod(counted_preferred),
    )

    candidates = tuple(compositions.permission_candidates)

    assert len(candidates) == target_count * 2
    assert {candidate.kind for candidate in candidates} == {
        ek.CAN_PASS_ROLE_TO_SERVICE,
        ek.CAN_PASS_ROLE_VIA_LAMBDA,
    }
    assert preferred_calls < target_count * 4


def test_pass_role_evaluates_each_service_principal_once_per_target(
    monkeypatch,
) -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission(
            "cloudformation:CreateStack",
            account_arn,
            "aws:account",
        ),
        _permission("ec2:RunInstances", account_arn, "aws:account"),
        _permission("eks:CreateNodegroup", account_arn, "aws:account"),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
        _permission("ssm:CreateDocument", account_arn, "aws:account"),
        _permission("ssm:CreateAssociation", account_arn, "aws:account"),
    )
    lookup = PrincipalLookup(
        trusted_services={
            ROLE_ARN: frozenset(
                {
                    "cloudformation.amazonaws.com",
                    "ec2.amazonaws.com",
                    "lambda.amazonaws.com",
                    "ssm.amazonaws.com",
                }
            )
        }
    )
    checked_services = []
    allows = ConditionEvidence.allows

    def counted_allows(
        evidence: ConditionEvidence,
        context: EvaluationContext,
    ) -> bool:
        checked_services.append(context.passed_to_service)
        return allows(evidence, context)

    monkeypatch.setattr(ConditionEvidence, "allows", counted_allows)

    edges = _edges(permissions, lookup)

    assert len(edges) == 1
    assert edges[0].properties.services == "cloudformation, ec2, eks, lambda, ssm"
    assert checked_services == [
        "cloudformation.amazonaws.com",
        "ec2.amazonaws.com",
        "lambda.amazonaws.com",
        "ssm.amazonaws.com",
    ]


@pytest.mark.parametrize("target_count", [256, 257])
def test_pass_role_stress_avoids_target_count_cache_cliff(
    target_count: int,
) -> None:
    lookup = BatchedRoleTrustLookup()

    edges = _pass_role_stress_edges(
        lookup,
        principal_count=2,
        target_count=target_count,
    )
    lookup_cache = lookup._cached_trust_rows.cache_info()

    assert len(edges) == 2 * target_count
    assert lookup.trust_loads == 1
    assert lookup_cache.hits == 1
    assert lookup_cache.misses == 1


@pytest.mark.parametrize("policy_count", [256, 257])
def test_policy_composition_avoids_per_policy_lookup_cache_cliff(
    policy_count: int,
) -> None:
    principals = (
        PRINCIPAL_ARN,
        f"arn:aws:iam::{ACCOUNT_ID}:role/operator",
    )
    policy_arns = tuple(
        f"arn:aws:iam::{ACCOUNT_ID}:policy/managed-{index}"
        for index in range(policy_count)
    )
    lookup = BatchedPolicyRelationshipLookup()
    lookup.relationships = tuple(
        ("attachment", policy_arn, principal_arn)
        for policy_arn in policy_arns
        for principal_arn in principals
    )

    emitted = 0
    for principal_arn in principals:
        permissions = tuple(
            ProvisionalPermission(
                principal_arn=principal_arn,
                principal_account_id=ACCOUNT_ID,
                action="iam:CreatePolicyVersion",
                resource_arn=policy_arn,
                resource_account_id=ACCOUNT_ID,
                resource_type="iam:policy",
                resource_has_policy=False,
            )
            for policy_arn in policy_arns
        )
        compositions = PrincipalCompositions(
            lookup,
            principal_arn,
            permissions,
        )
        emitted += sum(1 for _ in compositions.self_policy_candidates)
        emitted += sum(1 for _ in compositions.other_policy_candidates)

    cache = lookup._cached_relationships.cache_info()

    assert emitted == len(principals)
    assert lookup.relationship_loads == 1
    assert cache.misses == 1
    assert cache.hits == len(principals) - 1


def test_wildcard_permissions_emit_admin_creation_capabilities() -> None:
    role_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:role/*"
    user_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:user/*"
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:CreateRole", role_wildcard, "iam:role"),
        _permission("iam:AttachRolePolicy", role_wildcard, "iam:role"),
        _permission("iam:PassRole", role_wildcard, "iam:role"),
        _permission("sts:AssumeRole", role_wildcard, "iam:role"),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
        _permission("iam:CreateUser", user_wildcard, "iam:user"),
        _permission("iam:AttachUserPolicy", user_wildcard, "iam:user"),
        _permission("iam:CreateAccessKey", user_wildcard, "iam:user"),
    )

    edges = _edges(permissions)

    assert {edge.kind for edge in edges} == {
        ek.CAN_ATTACH_ROLE_POLICY_WILDCARD,
        ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
        ek.CAN_CREATE_AND_PASS_ADMIN_ROLE,
        ek.CAN_CREATE_AND_ACCESS_ADMIN_USER,
    }
    assert all(edge.end.value == account_arn for edge in edges)


def test_pass_role_condition_filters_admin_creation_service() -> None:
    role_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:role/*"
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    conditions = json.dumps(
        [
            {
                "evaluation_type": "identity",
                "evaluation_scope": "identity",
                "alternatives": [
                    {
                        "condition": {
                            "StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}
                        }
                    }
                ],
            }
        ]
    )
    base = (
        _permission("iam:CreateRole", role_wildcard, "iam:role"),
        _permission("iam:AttachRolePolicy", role_wildcard, "iam:role"),
        _permission(
            "iam:PassRole",
            role_wildcard,
            "iam:role",
            conditions,
        ),
    )

    assert ek.CAN_CREATE_AND_PASS_ADMIN_ROLE not in {
        edge.kind
        for edge in _edges(
            (*base, _permission("lambda:CreateFunction", account_arn, "aws:account"))
        )
    }
    assert ek.CAN_CREATE_AND_PASS_ADMIN_ROLE in {
        edge.kind
        for edge in _edges(
            (*base, _permission("ec2:RunInstances", account_arn, "aws:account"))
        )
    }


def test_pass_role_requires_service_action_and_role_trust() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
    )

    assert _edges(permissions) == []

    lookup = PrincipalLookup(
        trusted_services={ROLE_ARN: frozenset({"lambda.amazonaws.com"})}
    )
    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    assert edges[0].end.value == ROLE_ARN
    assert edges[0].properties.is_traversable is True
    assert edges[0].properties.services == "lambda"
    assert edges[0].properties.services_via_trust_rewrite == ""
    methods = json.loads(edges[0].properties.methods or "")
    assert methods[0]["service"] == "lambda"
    assert methods[0]["required_actions"] == ["lambda:CreateFunction"]


def test_pass_role_emits_only_observed_service_route_edges() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission("ec2:RunInstances", account_arn, "aws:account"),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
    )
    lookup = PrincipalLookup(
        trusted_services={ROLE_ARN: frozenset({"ec2.amazonaws.com"})}
    )

    edges = _edges(permissions, lookup, include_pass_role_routes=True)

    assert [edge.kind for edge in edges] == [
        ek.CAN_PASS_ROLE_TO_SERVICE,
        ek.CAN_PASS_ROLE_VIA_EC2,
    ]
    assert edges[0].properties.is_traversable is True
    assert edges[1].properties.is_traversable is False
    assert edges[1].end.value == ROLE_ARN
    assert [
        method["edge_kind"] for method in json.loads(edges[0].properties.methods)
    ] == [ek.CAN_PASS_ROLE_VIA_EC2]
    assert [
        component["action"]
        for component in json.loads(edges[0].properties.composite_components)
    ] == [
        "iam:PassRole",
        "ec2:RunInstances",
    ]


def test_pass_role_can_use_supported_trust_rewrite_path() -> None:
    function_arn = f"arn:aws:lambda:eu-west-1:{ACCOUNT_ID}:function:target"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission("iam:UpdateAssumeRolePolicy", ROLE_ARN, "iam:role"),
        _permission(
            "lambda:UpdateFunctionConfiguration",
            function_arn,
            "lambda:function",
        ),
    )

    edges = _edges(permissions)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    pass_role_edge = edges[0]
    assert pass_role_edge.properties.services == ""
    assert pass_role_edge.properties.services_via_trust_rewrite == "lambda"
    assert pass_role_edge.properties.has_trust_rewrite_path is True


def test_service_linked_role_cannot_use_trust_rewrite_path() -> None:
    function_arn = f"arn:aws:lambda:eu-west-1:{ACCOUNT_ID}:function:target"
    permissions = (
        _permission("iam:PassRole", SERVICE_LINKED_ROLE_ARN, "iam:role"),
        _permission(
            "iam:UpdateAssumeRolePolicy",
            SERVICE_LINKED_ROLE_ARN,
            "iam:role",
        ),
        _permission(
            "lambda:UpdateFunctionConfiguration",
            function_arn,
            "lambda:function",
        ),
    )

    assert _edges(permissions) == []


def test_service_linked_role_keeps_native_pass_role_path() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", SERVICE_LINKED_ROLE_ARN, "iam:role"),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
    )
    lookup = PrincipalLookup(
        trusted_services={SERVICE_LINKED_ROLE_ARN: frozenset({"lambda.amazonaws.com"})}
    )

    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    assert edges[0].end.value == SERVICE_LINKED_ROLE_ARN
    assert edges[0].properties.services == "lambda"
    assert edges[0].properties.services_via_trust_rewrite == ""


def test_pass_role_combines_conditional_service_paths_as_alternatives() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission(
            "ec2:RunInstances",
            account_arn,
            "aws:account",
            _condition_evidence_json("ec2", "aws:username", "ec2-operator"),
        ),
        _permission(
            "lambda:CreateFunction",
            account_arn,
            "aws:account",
            _condition_evidence_json("lambda", "aws:username", "lambda-operator"),
        ),
    )
    lookup = PrincipalLookup(
        trusted_services={
            ROLE_ARN: frozenset({"ec2.amazonaws.com", "lambda.amazonaws.com"})
        }
    )

    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    assert edges[0].properties.services == "ec2, lambda"
    evidence = ConditionEvidence.from_json(edges[0].properties.conditions)
    assert len(evidence.any_of) == 2
    assert evidence.allows(EvaluationContext(username="ec2-operator"))
    assert evidence.allows(EvaluationContext(username="lambda-operator"))
    assert not evidence.allows(EvaluationContext(username="other"))


def test_pass_role_is_unconditional_when_any_service_path_is_unconditional() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission("ec2:RunInstances", account_arn, "aws:account"),
        _permission(
            "lambda:CreateFunction",
            account_arn,
            "aws:account",
            _condition_evidence_json("lambda", "aws:username", "lambda-operator"),
        ),
    )
    lookup = PrincipalLookup(
        trusted_services={
            ROLE_ARN: frozenset({"ec2.amazonaws.com", "lambda.amazonaws.com"})
        }
    )

    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    assert edges[0].properties.services == "ec2, lambda"
    assert edges[0].properties.conditions == ""
    assert edges[0].properties.has_conditions is False


def test_pass_role_keeps_native_and_rewrite_paths_as_alternatives() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    function_arn = f"arn:aws:lambda:eu-west-1:{ACCOUNT_ID}:function:target"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission(
            "iam:UpdateAssumeRolePolicy",
            ROLE_ARN,
            "iam:role",
            _condition_evidence_json("trust", "aws:PrincipalAccount", ACCOUNT_ID),
        ),
        _permission(
            "ec2:RunInstances",
            account_arn,
            "aws:account",
            _condition_evidence_json("ec2", "aws:username", "ec2-operator"),
        ),
        _permission(
            "lambda:UpdateFunctionConfiguration",
            function_arn,
            "lambda:function",
            _condition_evidence_json("lambda", "aws:username", "lambda-operator"),
        ),
    )
    lookup = PrincipalLookup(
        trusted_services={ROLE_ARN: frozenset({"ec2.amazonaws.com"})}
    )

    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    edge = edges[0]
    assert edge.properties.services == "ec2"
    assert edge.properties.services_via_trust_rewrite == "lambda"
    assert edge.properties.has_trust_rewrite_path is True
    evidence = ConditionEvidence.from_json(edge.properties.conditions)
    assert len(evidence.any_of) == 2
    assert evidence.allows(EvaluationContext(username="ec2-operator"))
    assert evidence.allows(
        EvaluationContext(
            username="lambda-operator",
            principal_account_id=ACCOUNT_ID,
        )
    )
    assert not evidence.allows(
        EvaluationContext(
            username="lambda-operator",
            principal_account_id="999999999999",
        )
    )
    assert not evidence.allows(EvaluationContext(username="other"))


def test_pass_role_prefers_an_unconditional_method_for_one_service() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role"),
        _permission(
            "ec2:RunInstances",
            account_arn,
            "aws:account",
            _condition_evidence_json("run", "aws:username", "ec2-operator"),
        ),
        _permission("ec2:RequestSpotInstances", account_arn, "aws:account"),
    )
    lookup = PrincipalLookup(
        trusted_services={ROLE_ARN: frozenset({"ec2.amazonaws.com"})}
    )

    edges = _edges(permissions, lookup)

    assert [edge.kind for edge in edges] == [ek.CAN_PASS_ROLE_TO_SERVICE]
    assert edges[0].properties.services == "ec2"
    assert edges[0].properties.conditions == ""


def test_pass_role_consolidation_prefers_native_service_metadata() -> None:
    native = PermissionEdgeCandidate(
        principal_arn=PRINCIPAL_ARN,
        resource_arn=ROLE_ARN,
        resource_type="iam:role",
        kind=ek.CAN_PASS_ROLE_TO_SERVICE,
        services="lambda",
    )
    rewrite = PermissionEdgeCandidate(
        principal_arn=PRINCIPAL_ARN,
        resource_arn=ROLE_ARN,
        resource_type="iam:role",
        kind=ek.CAN_PASS_ROLE_TO_SERVICE,
        services_via_trust_rewrite="lambda",
        has_trust_rewrite_path=True,
    )

    candidate = PassRoleCompositions._consolidate_candidates((rewrite, native))

    assert candidate.services == "lambda"
    assert candidate.services_via_trust_rewrite == ""
    assert candidate.has_trust_rewrite_path is False


def test_pass_role_resolves_passed_to_service_condition() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    conditions = json.dumps(
        [
            {
                "evaluation_type": "identity",
                "evaluation_scope": "identity",
                "alternatives": [
                    {
                        "condition": {
                            "StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}
                        }
                    }
                ],
            }
        ]
    )
    permissions = (
        _permission("iam:PassRole", ROLE_ARN, "iam:role", conditions),
        _permission("lambda:CreateFunction", account_arn, "aws:account"),
    )
    lookup = PrincipalLookup(
        trusted_services={ROLE_ARN: frozenset({"lambda.amazonaws.com"})}
    )

    assert _edges(permissions, lookup) == []


def test_provider_creation_combines_with_each_role_trust_update() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    other_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/other"
    permissions = (
        _permission(
            "iam:CreateOpenIDConnectProvider",
            account_arn,
            "aws:account",
        ),
        _permission("iam:CreateSAMLProvider", account_arn, "aws:account"),
        _permission("iam:UpdateAssumeRolePolicy", ROLE_ARN, "iam:role"),
        _permission(
            "iam:UpdateAssumeRolePolicy",
            other_role_arn,
            "iam:role",
        ),
    )

    edges = _edges(permissions)

    assert [edge.kind for edge in edges].count(
        ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE
    ) == 2
    assert [edge.kind for edge in edges].count(
        ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE
    ) == 2
    assert {edge.end.value for edge in edges} == {ROLE_ARN, other_role_arn}


def test_service_linked_role_mutations_do_not_create_composite_edges() -> None:
    account_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
    role_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:role/*"
    permissions = (
        _permission(
            "iam:CreateOpenIDConnectProvider",
            account_arn,
            "aws:account",
        ),
        _permission("sts:AssumeRole", role_wildcard, "iam:role"),
        _permission(
            "iam:UpdateAssumeRolePolicy",
            SERVICE_LINKED_ROLE_ARN,
            "iam:role",
        ),
        _permission(
            "iam:AttachRolePolicy",
            SERVICE_LINKED_ROLE_ARN,
            "iam:role",
        ),
    )

    assert _edges(permissions) == []


def test_update_trust_and_wildcard_assume_combine_for_each_role() -> None:
    role_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:role/*"
    permissions = (
        _permission("sts:AssumeRole", role_wildcard, "iam:role"),
        _permission("iam:UpdateAssumeRolePolicy", ROLE_ARN, "iam:role"),
    )

    edges = _edges(permissions)

    assert [edge.kind for edge in edges] == [
        ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME
    ]
    assert edges[0].end.value == ROLE_ARN


def test_update_trust_and_assume_supports_self_role_target() -> None:
    role_principal = f"arn:aws:iam::{ACCOUNT_ID}:role/operator"
    permissions = tuple(
        ProvisionalPermission(
            principal_arn=role_principal,
            principal_account_id=ACCOUNT_ID,
            action=action,
            resource_arn=role_principal,
            resource_account_id=ACCOUNT_ID,
            resource_type="iam:role",
            resource_has_policy=False,
        )
        for action in ("sts:AssumeRole", "iam:UpdateAssumeRolePolicy")
    )

    compositions = PrincipalCompositions(
        PrincipalLookup(),
        role_principal,
        permissions,
    )
    edges = [
        permission_edge(candidate) for candidate in compositions.permission_candidates
    ]

    assert [edge.kind for edge in edges] == [
        ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME
    ]
    assert edges[0].start.value == role_principal
    assert edges[0].end.value == role_principal


def test_update_trust_and_assume_indexes_exact_role_targets(monkeypatch) -> None:
    comparisons = 0
    original_fnmatchcase = principal_compositions.fnmatchcase

    def counted_fnmatchcase(name: str, pattern: str) -> bool:
        nonlocal comparisons
        comparisons += 1
        return original_fnmatchcase(name, pattern)

    monkeypatch.setattr(
        principal_compositions,
        "fnmatchcase",
        counted_fnmatchcase,
    )
    permissions = tuple(
        _permission(action, f"{ROLE_ARN}-{index}", "iam:role")
        for index in range(100)
        for action in ("sts:AssumeRole", "iam:UpdateAssumeRolePolicy")
    )

    edges = _edges(permissions)

    assert len(edges) == 100
    assert comparisons == 100


def test_policy_update_composition_honors_boundaries_and_attachments() -> None:
    other_user_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/bob"
    permissions = (
        _permission("iam:PutUserPolicy", PRINCIPAL_ARN, "iam:user"),
        _permission("iam:CreateAccessKey", other_user_arn, "iam:user"),
        _permission("iam:AttachUserPolicy", other_user_arn, "iam:user"),
        _permission("iam:CreatePolicyVersion", POLICY_ARN, "iam:policy"),
    )
    lookup = PrincipalLookup(attachments={POLICY_ARN: frozenset({PRINCIPAL_ARN})})

    assert {edge.kind for edge in _edges(permissions, lookup)} == {
        ek.CAN_UPDATE_SELF_POLICY,
        ek.CAN_UPDATE_OTHER_POLICY,
    }
    bounded = PrincipalLookup(
        attachments={POLICY_ARN: frozenset({PRINCIPAL_ARN})},
        boundaries=frozenset({PRINCIPAL_ARN, other_user_arn}),
    )
    assert _edges(permissions, bounded) == []
