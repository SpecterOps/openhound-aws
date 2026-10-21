from dataclasses import asdict, replace

from dlt.common import json

from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.meta import META_EDGE_DEFINITIONS, S3_BUCKET_ALL
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.edges import (
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.kms_permissions import KMSPermissionProjector
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)

PRINCIPAL_ARN = "arn:aws:iam::123456789012:user/alice"
ACCOUNT_ID = "123456789012"
BUCKET_ARN = "arn:aws:s3:::example"
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/example"


class PermissionLookup:
    def principal_policy_relationships(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return ()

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


def test_permissions_uses_supplied_native_rows() -> None:
    permission = ProvisionalPermission(
        principal_arn=PRINCIPAL_ARN,
        principal_account_id="123456789012",
        action="s3:GetBucketPolicy",
        resource_arn=BUCKET_ARN,
        resource_account_id="123456789012",
        resource_type="s3:bucket",
        resource_has_policy=False,
    )
    lookup = PermissionLookup()
    permissions = Permissions(BUCKET_ARN, lookup, permission_rows=(permission,))

    assert tuple(permissions.permission_candidates) == (
        _candidate(ek.CAN_GET_BUCKET_POLICY),
    )
    assert permissions.permissions == (permission,)


def test_meta_definitions_require_multiple_primitive_permissions() -> None:
    assert all(
        len(definition.constituents) >= 2 for definition in META_EDGE_DEFINITIONS
    )


def test_finalizer_suppresses_primitives_consumed_by_highest_priority_meta() -> None:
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

    finalized = tuple(
        KMSPermissionProjector(
            "CUSTOMER",
            permission_rows=evaluated,
        ).permission_candidates
    )
    kinds = {candidate.kind for candidate in finalized}

    assert kinds == {ek.KMS_KEY_ALL}
    assert finalized[0].composed is True
    components = json.loads(finalized[0].composite_components)
    kms_all = next(
        definition
        for definition in META_EDGE_DEFINITIONS
        if definition.kind == ek.KMS_KEY_ALL
    )
    assert {component["kind"] for component in components} == kms_all.constituents
    assert all(component["target_arn"] == KEY_ARN for component in components)


def test_finalizer_keeps_incomplete_meta_constituents() -> None:
    evaluated = (
        EvaluatedPermission(
            principal_arn=PRINCIPAL_ARN,
            principal_account_id="123456789012",
            action="kms:Decrypt",
            resource_arn=KEY_ARN,
            resource_account_id="123456789012",
            resource_type="kms:key",
        ),
    )

    finalized = tuple(Permissions(KEY_ARN, PermissionLookup()).project(evaluated))

    assert [candidate.kind for candidate in finalized] == [
        ek.CAN_DECRYPT_KMS_KEY
    ]


def test_meta_candidates_preserve_consolidated_condition_evidence() -> None:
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
    bucket_all = permissions._meta_candidate(
        S3_BUCKET_ALL,
        consolidated[(PRINCIPAL_ARN, BUCKET_ARN, "s3:bucket")],
    )

    assert bucket_all is not None
    assert len(primitives) == len(S3_BUCKET_ALL.constituents) + 1
    assert bucket_all.composed is True
    assert bucket_all.traversable is True
    components = json.loads(bucket_all.composite_components)
    assert {component["kind"] for component in components} == set(
        S3_BUCKET_ALL.constituents
    )
    assert _statement_ids(bucket_all.condition_evidence) == {
        "conditional-1",
        "conditional-2",
    }
    assert permissions._meta_candidate(S3_BUCKET_ALL, {}) is None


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
    assert edge.properties.trusted_roles is None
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
    assert json.loads(edge.properties.trusted_roles) == [candidate.resource_arn]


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

    assert kinds == {ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET}
