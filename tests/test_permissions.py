import json
from dataclasses import asdict, replace

from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS, S3_BUCKET_ALL
from openhound_aws.permissions.base import (
    AccountPermissions,
    Permissions,
    PrincipalPermissionScope,
)
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.role_permissions import RolePermissions
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import EvaluationContext


PRINCIPAL_ARN = "arn:aws:iam::123456789012:user/alice"
ACCOUNT_ID = "123456789012"
BUCKET_ARN = "arn:aws:s3:::example"
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/example"


class PermissionLookup:
    def __init__(
        self,
        *,
        resource_permissions: tuple[ProvisionalPermission, ...] = (),
        principal_permissions: tuple[ProvisionalPermission, ...] = (),
        account_permissions: tuple[ProvisionalPermission, ...] = (),
    ) -> None:
        self.resource_permissions = resource_permissions
        self.principal_permissions = principal_permissions
        self.account_permissions = account_permissions
        self.resource_requests: list[str] = []
        self.principal_requests: list[str] = []
        self.account_requests: list[str] = []

    def permissions_for_resource(
        self,
        resource_arn: str,
    ) -> tuple[ProvisionalPermission, ...]:
        self.resource_requests.append(resource_arn)
        return self.resource_permissions

    def principal_evaluation_permissions(
        self,
        principal_arn: str,
    ) -> tuple[ProvisionalPermission, ...]:
        self.principal_requests.append(principal_arn)
        return self.principal_permissions

    def principal_policy_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return ()

    def permissions_for_account(
        self,
        account_id: str,
    ) -> tuple[ProvisionalPermission, ...]:
        self.account_requests.append(account_id)
        return self.account_permissions

    def principal_condition_values(self, principal_arn: str) -> tuple:
        return (
            ACCOUNT_ID,
            "IAMUser",
            "alice",
            "AIDAALICE",
            "[]",
            True,
            None,
            None,
        )

    def account_organization(self, account_id: str) -> None:
        return None


def _candidate(kind: str, conditions: str = "") -> PermissionEdgeCandidate:
    return PermissionEdgeCandidate(
        principal_arn=PRINCIPAL_ARN,
        resource_arn=BUCKET_ARN,
        resource_type="s3:bucket",
        kind=kind,
        condition_evidence=ConditionEvidence.from_json(conditions),
    )


def _statement_ids(evidence: ConditionEvidence) -> set[str | None]:
    return {
        alternative.statement_id
        for path in evidence.any_of
        for scope in path.all_of
        for alternative in scope.alternatives
    }


def test_primitive_candidate_maps_only_registered_actions() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:GetBucketPolicy",
        resource_arn=BUCKET_ARN,
        resource_account_id="123456789012",
        resource_type="s3:bucket",
        resource_has_policy=True,
        condition_evidence=ConditionEvidence.from_json('[{"source":"identity"}]'),
    )

    permissions = Permissions(BUCKET_ARN, PermissionLookup())
    evaluated = EvaluatedPermission.from_provisional(permission)
    candidate = permissions._primitive_candidate(evaluated)

    assert candidate == _candidate(
        ek.CAN_GET_BUCKET_POLICY,
        '[{"source":"identity"}]',
    )
    assert (
        permissions._primitive_candidate(
            replace(evaluated, action="service:UnregisteredAction")
        )
        is None
    )


def test_candidate_consolidation_prefers_an_unconditional_source() -> None:
    candidates = (
        _candidate(
            ek.CAN_GET_BUCKET_POLICY,
            '[{"statement_id":"conditional"}]',
        ),
        _candidate(ek.CAN_GET_BUCKET_POLICY),
        _candidate(
            ek.CAN_LIST_BUCKET,
            '[{"statement_id": "list"}]',
        ),
    )

    permissions = Permissions(BUCKET_ARN, PermissionLookup())
    consolidated = permissions._consolidate_candidates(candidates)
    bucket_candidates = consolidated[(PRINCIPAL_ARN, BUCKET_ARN, "s3:bucket")]

    assert bucket_candidates == {
        ek.CAN_GET_BUCKET_POLICY: _candidate(ek.CAN_GET_BUCKET_POLICY),
        ek.CAN_LIST_BUCKET: _candidate(
            ek.CAN_LIST_BUCKET,
            '[{"statement_id": "list"}]',
        ),
    }


def test_candidate_consolidation_merges_conditional_alternatives() -> None:
    permissions = Permissions(BUCKET_ARN, PermissionLookup())

    consolidated = permissions._consolidate_candidates(
        (
            _candidate(
                ek.CAN_GET_BUCKET_POLICY,
                '[{"statement_id":"identity"}]',
            ),
            _candidate(
                ek.CAN_GET_BUCKET_POLICY,
                '[{"statement_id":"resource"}]',
            ),
        )
    )
    bucket_candidates = consolidated[(PRINCIPAL_ARN, BUCKET_ARN, "s3:bucket")]
    candidate = bucket_candidates[ek.CAN_GET_BUCKET_POLICY]

    assert len(bucket_candidates) == 1
    assert _statement_ids(candidate.condition_evidence) == {"identity", "resource"}


def test_identity_permissions_are_routed_by_action_not_resource_policy_flag() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:GetBucketPolicy",
        resource_arn=BUCKET_ARN,
        resource_account_id="123456789012",
        resource_type="s3:bucket",
        resource_has_policy=False,
    )

    permissions = Permissions(BUCKET_ARN, PermissionLookup())

    assert tuple(
        permissions.identity_permissions(
            {"s3:GetBucketPolicy"},
            permissions=(permission,),
        )
    ) == (EvaluatedPermission.from_provisional(permission),)
    assert tuple(
        permissions.identity_permissions(
            {"s3:GetBucketPolicy"},
            permissions=(replace(permission, resource_has_policy=True),),
        )
    ) == (EvaluatedPermission.from_provisional(permission),)
    assert (
        tuple(
            permissions.identity_permissions(
                {"s3:ListBucket"},
                permissions=(permission,),
            )
        )
        == ()
    )


def test_identity_permissions_reject_cross_account_resources() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="ec2:TerminateInstances",
        resource_arn=("arn:aws:ec2:us-east-1:210987654321:instance/i-example"),
        resource_account_id="210987654321",
        resource_type="ec2:instance",
        resource_has_policy=False,
    )

    permissions = Permissions(BUCKET_ARN, PermissionLookup())

    assert tuple(permissions.identity_permissions(permissions=(permission,))) == ()


def test_identity_permissions_resolve_deferred_resource_selectors() -> None:
    matching_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/alice"
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="allow:variable-resource",
        condition=None,
        resource=f"arn:aws:iam::{ACCOUNT_ID}:role/${{aws:username}}",
        policy_version="2012-10-17",
    )
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id=ACCOUNT_ID,
        action="iam:UpdateAssumeRolePolicy",
        resource_arn=matching_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type="iam:role",
        resource_has_policy=False,
        condition_evidence=evidence,
    )
    permissions = Permissions(matching_arn, PermissionLookup())

    assert tuple(
        permissions.identity_permissions(permissions=(permission,))
    ) == (
        EvaluatedPermission.from_provisional(
            replace(permission, condition_evidence=ConditionEvidence())
        ),
    )
    assert (
        tuple(
            permissions.identity_permissions(
                permissions=(
                    replace(
                        permission,
                        resource_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/bob",
                    ),
                )
            )
        )
        == ()
    )


def test_permissions_owns_the_resource_permission_source() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:GetBucketPolicy",
        resource_arn=BUCKET_ARN,
        resource_account_id="123456789012",
        resource_type="s3:bucket",
        resource_has_policy=False,
    )
    lookup = PermissionLookup(resource_permissions=(permission,))
    permissions = Permissions(BUCKET_ARN, lookup)

    assert tuple(permissions.permission_candidates) == (
        _candidate(ek.CAN_GET_BUCKET_POLICY),
    )
    assert permissions.permissions == (permission,)
    assert lookup.resource_requests == [BUCKET_ARN]
    assert lookup.principal_requests == []


def test_principal_permissions_owns_the_principal_permission_source() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:GetBucketPolicy",
        resource_arn=BUCKET_ARN,
        resource_account_id="123456789012",
        resource_type="s3:bucket",
        resource_has_policy=False,
    )
    lookup = PermissionLookup(principal_permissions=(permission,))
    permissions = PrincipalPermissionScope(PRINCIPAL_ARN, lookup)

    assert tuple(permissions.permission_candidates) == (
        _candidate(ek.CAN_GET_BUCKET_POLICY),
    )
    assert lookup.resource_requests == []
    assert lookup.principal_requests == [PRINCIPAL_ARN]


def test_account_permissions_owns_the_account_permission_source() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:ListAllMyBuckets",
        resource_arn="arn:aws:iam::123456789012:root",
        resource_account_id="123456789012",
        resource_type="aws:account",
        resource_has_policy=False,
    )
    lookup = PermissionLookup(account_permissions=(permission,))
    permissions = AccountPermissions(
        permission.resource_arn,
        "123456789012",
        lookup,
        {"s3:ListAllMyBuckets"},
    )

    assert tuple(permissions.permission_candidates) == (
        PermissionEdgeCandidate(
            principal_arn=PRINCIPAL_ARN,
            resource_arn=permission.resource_arn,
            resource_type="aws:account",
            kind=ek.CAN_LIST_ALL_MY_BUCKETS,
        ),
    )
    assert lookup.resource_requests == []
    assert lookup.account_requests == ["123456789012"]


def test_role_permissions_accept_account_streamed_rows() -> None:
    role_arns = (
        f"arn:aws:iam::{ACCOUNT_ID}:role/app",
        f"arn:aws:iam::{ACCOUNT_ID}:role/worker",
    )
    raw_rows = [
        (
            PRINCIPAL_ARN,
            ACCOUNT_ID,
            "sts:AssumeRole",
            role_arn,
            ACCOUNT_ID,
            "iam:role",
            True,
            "",
        )
        for role_arn in role_arns
    ]

    class BatchedRoleLookup:
        def resource_model_permissions_for_resource(
            self,
            resource_arn: str,
            additional_actions: frozenset[str] = frozenset(),
        ):
            raise AssertionError(f"unexpected per-role lookup for {resource_arn}")

    lookup = BatchedRoleLookup()
    permissions_by_role = {
        role_arn: RolePermissions(
            role_arn,
            ACCOUNT_ID,
            "iam:role",
            lookup,
            (row for row in raw_rows if row[3] == role_arn),
        ).permissions
        for role_arn in role_arns
    }

    assert {
        role_arn: tuple(permission.resource_arn for permission in permissions)
        for role_arn, permissions in permissions_by_role.items()
    } == {
        role_arns[0]: (role_arns[0],),
        role_arns[1]: (role_arns[1],),
    }


def _role_trust_statement(
    role_arn: str,
    statement: dict,
) -> ResourcePolicyStatementRow:
    condition = statement.get("Condition")
    return ResourcePolicyStatementRow(
        statement_id="role-trust:0",
        policy_eval_type="role_trust",
        policy_resource_arn=role_arn,
        resource_type="iam:role",
        resource_account_id=ACCOUNT_ID,
        statement_json=json.dumps(statement),
        effect=statement["Effect"],
        principal_json=json.dumps(statement.get("Principal")),
        condition=json.dumps(condition) if condition is not None else None,
        has_action="Action" in statement,
        has_not_action="NotAction" in statement,
        has_resource="Resource" in statement,
        has_not_resource="NotResource" in statement,
        policy_version="2012-10-17",
    )


def test_role_permissions_skip_context_and_preserve_each_identity_path() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
    identity_evidence = tuple(
        ConditionEvidence.from_scope(
            evaluation_type="Identity",
            evaluation_scope=PRINCIPAL_ARN,
            statement_id=f"identity-{index}",
            condition={"StringEquals": {"aws:username": f"alice-{index}"}},
        )
        for index in range(2)
    )
    permission_rows = tuple(
        ProvisionalPermission(
            principal_arn=PRINCIPAL_ARN,
            principal_account_id=ACCOUNT_ID,
            action="sts:AssumeRole",
            resource_arn=role_arn,
            resource_account_id=ACCOUNT_ID,
            resource_type="iam:role",
            resource_has_policy=True,
            condition_evidence=evidence,
        )
        for evidence in identity_evidence
    )
    statements = (
        _role_trust_statement(
            role_arn,
            {
                "Effect": "Allow",
                "Principal": {"AWS": PRINCIPAL_ARN},
                "Action": "sts:AssumeRole",
            },
        ),
    )

    class Lookup:
        def resource_policy_statements(self, resource_arn: str):
            assert resource_arn == role_arn
            return statements

    class InstrumentedRolePermissions(RolePermissions):
        context_builds = 0

        def _evaluation_context(self, request):
            self.context_builds += 1
            return EvaluationContext(
                principal_arn=request.principal_arn,
                principal_account_id=request.principal_account_id,
                resource_account_id=request.resource_account_id,
            )

    permissions = InstrumentedRolePermissions(
        role_arn,
        ACCOUNT_ID,
        "iam:role",
        Lookup(),
        permission_rows,
    )

    evaluated = list(permissions._identity_assume_role_permissions())

    assert permissions.context_builds == 0
    assert [_statement_ids(row.condition_evidence) for row in evaluated] == [
        {"identity-0"},
        {"identity-1"},
    ]


def test_role_permissions_build_context_only_for_matching_conditions() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id=ACCOUNT_ID,
        action="sts:AssumeRole",
        resource_arn=role_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type="iam:role",
        resource_has_policy=True,
    )
    statements = (
        _role_trust_statement(
            role_arn,
            {
                "Effect": "Allow",
                "Principal": {"AWS": PRINCIPAL_ARN},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:PrincipalArn": PRINCIPAL_ARN}
                },
            },
        ),
    )

    class Lookup:
        def resource_policy_statements(self, resource_arn: str):
            assert resource_arn == role_arn
            return statements

    class InstrumentedRolePermissions(RolePermissions):
        context_builds = 0

        def _evaluation_context(self, request):
            self.context_builds += 1
            return EvaluationContext(
                principal_arn=request.principal_arn,
                principal_account_id=request.principal_account_id,
                resource_account_id=request.resource_account_id,
            )

    permissions = InstrumentedRolePermissions(
        role_arn,
        ACCOUNT_ID,
        "iam:role",
        Lookup(),
        (permission,),
    )

    assert len(list(permissions._identity_assume_role_permissions())) == 1
    assert permissions.context_builds == 1


def test_role_permissions_reject_static_principal_without_context() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id=ACCOUNT_ID,
        action="sts:AssumeRole",
        resource_arn=role_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type="iam:role",
        resource_has_policy=True,
    )
    statements = (
        _role_trust_statement(
            role_arn,
            {
                "Effect": "Allow",
                "Principal": {
                    "AWS": f"arn:aws:iam::{ACCOUNT_ID}:user/someone-else"
                },
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:PrincipalArn": PRINCIPAL_ARN}
                },
            },
        ),
    )

    class Lookup:
        def resource_policy_statements(self, resource_arn: str):
            assert resource_arn == role_arn
            return statements

    class InstrumentedRolePermissions(RolePermissions):
        context_builds = 0

        def _evaluation_context(self, request):
            self.context_builds += 1
            return EvaluationContext()

    permissions = InstrumentedRolePermissions(
        role_arn,
        ACCOUNT_ID,
        "iam:role",
        Lookup(),
        (permission,),
    )

    assert list(permissions._identity_assume_role_permissions()) == []
    assert permissions.context_builds == 0


def test_role_permissions_preserve_unresolved_resource_selector_evidence() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id=ACCOUNT_ID,
        action="sts:AssumeRole",
        resource_arn=role_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type="iam:role",
        resource_has_policy=True,
    )
    statements = (
        _role_trust_statement(
            role_arn,
            {
                "Effect": "Allow",
                "Principal": {"AWS": PRINCIPAL_ARN},
                "Action": "sts:AssumeRole",
                "Resource": (
                    f"arn:aws:iam::{ACCOUNT_ID}:role/"
                    "${aws:ResourceTag/Name}"
                ),
            },
        ),
    )

    class Lookup:
        def resource_policy_statements(self, resource_arn: str):
            assert resource_arn == role_arn
            return statements

    class InstrumentedRolePermissions(RolePermissions):
        def _evaluation_context(self, request):
            return EvaluationContext(
                principal_arn=request.principal_arn,
                principal_account_id=request.principal_account_id,
                resource_account_id=request.resource_account_id,
                resource_tags=None,
            )

    permissions = InstrumentedRolePermissions(
        role_arn,
        ACCOUNT_ID,
        "iam:role",
        Lookup(),
        (permission,),
    )

    evaluated = list(permissions._identity_assume_role_permissions())

    assert len(evaluated) == 1
    assert evaluated[0].condition_evidence


def test_meta_definitions_require_multiple_primitive_permissions() -> None:
    assert all(
        len(definition.constituents) >= 2 for definition in META_EDGE_DEFINITIONS
    )


def test_finalizer_keeps_primitives_and_adds_meta_candidates() -> None:
    actions = {
        "kms:Decrypt",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:CreateGrant",
        "kms:PutKeyPolicy",
        "kms:DisableKey",
        "kms:ScheduleKeyDeletion",
    }
    evaluated = tuple(
        EvaluatedPermission(
            principal_arn=PRINCIPAL_ARN,
            principal_account_id="123456789012",
            action=action,
            resource_arn=KEY_ARN,
            resource_account_id="123456789012",
            resource_type="kms:key",
        )
        for action in actions
    )

    class StaticPermissions(Permissions):
        def _evaluate_permissions(self):
            yield from evaluated

    finalized = tuple(
        StaticPermissions(BUCKET_ARN, PermissionLookup()).permission_candidates
    )
    kinds = {candidate.kind for candidate in finalized}

    assert {
        ek.CAN_DECRYPT_KMS_KEY,
        ek.CAN_ENCRYPT_KMS_KEY,
        ek.CAN_GENERATE_KMS_DATA_KEY,
        ek.CAN_CREATE_KMS_GRANT,
        ek.CAN_MODIFY_KMS_KEY_POLICY,
        ek.CAN_DISABLE_KMS_KEY,
        ek.CAN_SCHEDULE_KMS_KEY_DELETION,
    }.issubset(kinds)
    assert ek.CAN_SELF_GRANT_KMS_OPS not in kinds
    assert ek.KMS_KEY_READ in kinds
    assert ek.KMS_KEY_ALL in kinds
    assert all(
        candidate.composed
        for candidate in finalized
        if candidate.kind in {ek.KMS_KEY_READ, ek.KMS_KEY_ALL}
    )


def test_meta_candidates_are_additive_and_preserve_condition_evidence() -> None:
    conditional_kind = next(iter(S3_BUCKET_ALL.constituents))
    primitives = [
        _candidate(kind)
        for kind in S3_BUCKET_ALL.constituents
        if kind != conditional_kind
    ]
    primitives.extend(
        [
            _candidate(conditional_kind, '[{"statement_id":"conditional-1"}]'),
            _candidate(conditional_kind, '[{"statement_id":"conditional-2"}]'),
        ]
    )

    permissions = Permissions(BUCKET_ARN, PermissionLookup())
    consolidated = permissions._consolidate_candidates(primitives)
    summaries = tuple(
        permissions._meta_candidates(
            consolidated[(PRINCIPAL_ARN, BUCKET_ARN, "s3:bucket")]
        )
    )
    bucket_all = next(
        candidate for candidate in summaries if candidate.kind == ek.S3_BUCKET_ALL
    )

    assert len(primitives) == len(S3_BUCKET_ALL.constituents) + 1
    assert bucket_all.composed is True
    assert bucket_all.traversable is True
    assert _statement_ids(bucket_all.condition_evidence) == {
        "conditional-1",
        "conditional-2",
    }
    assert tuple(permissions._meta_candidates({})) == ()


def test_permission_candidate_projects_to_exact_arn_edge() -> None:
    candidate = _candidate(
        ek.CAN_GET_BUCKET_POLICY,
        '[{"statement_id":"conditional"}]',
    )

    edge = permission_edge(candidate)

    assert edge.kind == ek.CAN_GET_BUCKET_POLICY
    assert edge.start.value == PRINCIPAL_ARN
    assert edge.start.match_by == "id"
    assert edge.end.value == BUCKET_ARN
    assert edge.end.match_by == "id"
    assert edge.properties.is_traversable is False
    assert edge.properties.has_conditions is True
    assert edge.properties.conditions == candidate.condition_evidence.to_json()
    assert edge.properties.has_trust_policy_conditions is False
    assert edge.properties.trust_policy_conditions == ""
    serialized_properties = asdict(edge)["properties"]
    assert serialized_properties["is_traversable"] is False
    assert "traversable" not in serialized_properties


def test_permission_candidate_separates_policy_and_trust_conditions() -> None:
    identity_evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope=PRINCIPAL_ARN,
        statement_id="identity-condition",
        condition={"StringEquals": {"aws:username": "alice"}},
    )
    trust_evidence = ConditionEvidence.from_scope(
        evaluation_type="role_trust",
        evaluation_scope="arn:aws:iam::123456789012:role/example",
        statement_id="trust-condition",
        condition={"StringEquals": {"sts:ExternalId": "example"}},
    )
    candidate = replace(
        _candidate(ek.CAN_ASSUME_ROLE),
        condition_evidence=identity_evidence.require(trust_evidence),
    )

    edge = permission_edge(candidate)

    conditions = ConditionEvidence.from_json(edge.properties.conditions)
    trust_conditions = ConditionEvidence.from_json(
        edge.properties.trust_policy_conditions
    )
    assert edge.properties.has_conditions is True
    assert edge.properties.has_trust_policy_conditions is True
    assert {
        scope.evaluation_type for path in conditions.any_of for scope in path.all_of
    } == {"identity"}
    assert {
        scope.evaluation_type
        for path in trust_conditions.any_of
        for scope in path.all_of
    } == {"role_trust"}


def test_permission_edge_definitions_cover_user_and_role_principals() -> None:
    definitions = permission_edge_definitions(
        "s3:bucket",
        ["s3:GetBucketPolicy", "service:UnregisteredAction"],
    )

    actual = {
        (definition.start, definition.end, definition.kind)
        for definition in definitions
    }
    assert actual == {
        (nk.USER, nk.S3_BUCKET, ek.CAN_GET_BUCKET_POLICY),
        (nk.ROLE, nk.S3_BUCKET, ek.CAN_GET_BUCKET_POLICY),
    }


def test_permission_edge_definitions_include_reachable_composed_edges() -> None:
    definitions = permission_edge_definitions(
        "kms:key",
        [
            "kms:Decrypt",
            "kms:Encrypt",
            "kms:GenerateDataKey",
            "kms:CreateGrant",
            "kms:PutKeyPolicy",
            "kms:DisableKey",
            "kms:ScheduleKeyDeletion",
        ],
    )

    kinds = {definition.kind for definition in definitions}

    assert ek.CAN_SELF_GRANT_KMS_OPS not in kinds
    assert ek.KMS_KEY_READ in kinds
    assert ek.KMS_KEY_ALL in kinds


def test_permission_edge_definitions_include_action_based_meta_edges() -> None:
    definitions = permission_edge_definitions(
        "cloudformation:stack",
        [
            "cloudformation:CreateChangeSet",
            "cloudformation:ExecuteChangeSet",
        ],
    )

    kinds = {definition.kind for definition in definitions}

    assert {
        ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET,
        ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET,
        ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
    }.issubset(kinds)
