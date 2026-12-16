"""AWS graph conversion must never serialize a same-node relationship."""

from dataclasses import asdict

import pytest
from openhound.core.asset import BaseAsset
from openhound.sources.opengraph.source import _generate_graph_content

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.main import app
from openhound_aws.models.role import Role
from openhound_aws.permissions.edges import finalized_permission_edges

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/app"
OTHER = f"arn:aws:iam::{ACCOUNT}:role/other"


class Lookup:
    def permission_boundary(self, arn):
        return None

    def account_exists(self, account):
        return False


def convert(rows, model, batch_size=2):
    def context(asset):
        asset._lookup = Lookup()

    return list(_generate_graph_content(rows, model, batch_size, context))


def edges(contents):
    return [
        edge
        for item in contents
        if item["graph"]["entity_type"] == "edge"
        for edge in item["graph"]["content"]
    ]


def assert_no_self_edges(emitted):
    for edge in emitted:
        start, end = edge["start"], edge["end"]
        if start["match_by"] == end["match_by"] == "id":
            assert start["value"] != end["value"], edge


def test_self_trust_conversion_keeps_containment_and_valid_inverse_edges():
    contents = convert(
        [
            {
                "RoleName": "app",
                "RoleId": "AROAAPP",
                "Arn": ROLE,
                "Path": "/",
                "CreateDate": "2024-01-01T00:00:00Z",
                "AccountId": ACCOUNT,
                "AssumeRolePolicyDocument": {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Principal": {"AWS": [ROLE, OTHER]},
                    }
                },
            }
        ],
        Role,
    )
    emitted = edges(contents)
    assert_no_self_edges(emitted)
    assert [(e["kind"], e["start"]["value"], e["end"]["value"]) for e in emitted] == [
        (ek.CONTAINS, account_node_id(ACCOUNT), ROLE),
        (ek.TRUSTS, ROLE, OTHER),
        (ek.TRUSTED_BY, OTHER, ROLE),
    ]
    assert [
        c["graph"]["content"]["id"]
        for c in contents
        if c["graph"]["entity_type"] == "node"
    ] == [ROLE]


@pytest.mark.parametrize(
    "action", ["iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy"]
)
def test_self_permission_conversion_preserves_valid_edges(action):
    @app.asset()
    class Permissions(BaseAsset):
        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            rows = (
                (ROLE, ACCOUNT, action, target, ACCOUNT, "iam:role", True, "")
                for target in (ROLE, OTHER)
            )
            yield from finalized_permission_edges(rows, "iam:role")

    try:
        emitted = edges(convert([{}], Permissions))
        assert_no_self_edges(emitted)
        expected = [
            asdict(edge)
            for edge in finalized_permission_edges(
                [(ROLE, ACCOUNT, action, OTHER, ACCOUNT, "iam:role", True, "")],
                "iam:role",
            )
        ]
        assert emitted == expected
        assert emitted
    finally:
        app.assets.remove(Permissions)


# Minimal offline collection rows cover every registered asset, including the
# support assets that intentionally produce no graph. Several rows deliberately
# alias references to their owner, as can happen in untrusted collection input.
ROOT = account_node_id(ACCOUNT)
DATE = "2024-01-01T00:00:00Z"
SAML_TARGET = {
    "account_id": ACCOUNT,
    "role_arn": ROLE,
    "provider_arn": f"arn:aws:iam::{ACCOUNT}:saml-provider/idp",
    "acs_url": "https://signin.aws.amazon.com/saml",
}
SAML_EDGES = [
    "SAML_Implements",
    "SAML_TrustsIssuer",
    "SAML_HasAssertionConsumerService",
    *["SAML_HasAccountResolutionRule", "SAML_UsesAccountResolutionField"] * 3,
    "SAML_HasAccount",
    "SAML_HasAccountResolutionValue",
]
ASSET_ROWS = {
    "Account": ({"AccountId": ACCOUNT}, [ek.HAS_EXTERNAL_ROLE_TRUST]),
    "CloudFormationStack": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "Stack": {"StackId": ROLE, "StackName": "app", "RoleARN": ROLE},
        },
        [ek.CONTAINS],
    ),
    "CloudFormationStackSet": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "StackSet": {"StackSetName": "app", "StackSetARN": ROLE},
        },
        [ek.CONTAINS],
    ),
    "CloudFormationStackResource": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "StackId": ROLE,
            "StackName": "app",
            "StackArn": ROLE,
            "Resource": {},
        },
        [],
    ),
    "EC2Instance": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "Arn": ROLE,
            "Instance": {"InstanceId": "i-1", "IamInstanceProfile": {"Arn": ROLE}},
        },
        [ek.CONTAINS],
    ),
    "EKSCluster": ({"name": "app", "arn": ROLE, "accountId": ACCOUNT}, [ek.CONTAINS]),
    "EKSNodeGroup": (
        {
            "nodegroupName": "app",
            "nodegroupArn": ROLE,
            "clusterArn": ROLE,
            "nodeRole": ROLE,
            "accountId": ACCOUNT,
        },
        [ek.CONTAINS],
    ),
    "EKSAccessEntry": (
        {
            "clusterName": "app",
            "principalArn": ROLE,
            "accountId": ACCOUNT,
            "region": "us-east-1",
        },
        [],
    ),
    "Group": (
        {
            "GroupName": "app",
            "GroupId": "g-1",
            "Arn": ROOT,
            "Path": "/",
            "CreateDate": DATE,
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "IdentityProvider": (
        {
            "ProviderArn": ROOT,
            "ProviderType": "SAML",
            "CreateDate": DATE,
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "InlinePolicy": (
        {
            "EntityType": "Role",
            "EntityName": "app",
            "EntityId": "r-1",
            "EntityArn": ROLE,
            "PolicyName": "app",
            "PolicyDocument": {},
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "KMSKey": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "KeyMetadata": {"KeyId": "k-1", "Arn": ROOT},
        },
        [],
    ),
    "LambdaFunction": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "Function": {
                "FunctionName": "app",
                "FunctionArn": ROLE,
                "Role": ROLE,
                "KMSKeyArn": ROLE,
            },
        },
        [ek.CONTAINS],
    ),
    "UserGroupMembership": (
        {
            "UserName": "app",
            "UserArn": ROLE,
            "GroupName": "app",
            "GroupId": "g-1",
            "GroupArn": ROLE,
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "OIDCProvider": ({"Arn": ROOT, "AccountId": ACCOUNT}, []),
    "ServiceControlPolicy": (
        {
            "AccountId": ACCOUNT,
            "Id": "p-1",
            "Arn": ROOT,
            "Name": "app",
            "Type": "SERVICE_CONTROL_POLICY",
        },
        [],
    ),
    "ResourceControlPolicy": (
        {
            "AccountId": ACCOUNT,
            "Id": "p-1",
            "Arn": ROOT,
            "Name": "app",
            "Type": "RESOURCE_CONTROL_POLICY",
        },
        [],
    ),
    "Organization": (
        {"AccountId": ACCOUNT, "Organization": {"Id": "o-1", "Arn": ROOT}},
        [],
    ),
    "EKSPodIdentity": (
        {
            "clusterName": "app",
            "associationId": "a-1",
            "clusterArn": ROLE,
            "roleArn": ROLE,
        },
        [],
    ),
    "Policy": (
        {
            "PolicyName": "app",
            "PolicyId": "p-1",
            "Arn": ROOT,
            "Path": "/",
            "DefaultVersionId": "v1",
            "IsAWSManaged": False,
            "PolicyDocument": {},
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "PolicyAttachment": (
        {
            "PolicyArn": ROLE,
            "EntityType": "Role",
            "EntityName": "app",
            "EntityId": "r-1",
            "EntityArn": ROLE,
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "AWSRegion": ({"AccountId": ACCOUNT, "RegionName": "us-east-1"}, []),
    "Resource": (
        {
            "Arn": ROOT,
            "OwningAccountId": ACCOUNT,
            "Region": "global",
            "ResourceType": "iam:role",
            "Service": "iam",
            "Properties": [],
        },
        [],
    ),
    "Role": (
        {
            "RoleName": "app",
            "RoleId": "r-1",
            "Arn": ROOT,
            "Path": "/",
            "AccountId": ACCOUNT,
        },
        [],
    ),
    "S3Bucket": ({"AccountId": ACCOUNT, "Arn": ROOT, "Bucket": {"Name": "app"}}, []),
    "S3AccountPublicAccessBlock": ({"AccountId": ACCOUNT, "Region": "us-east-1"}, []),
    "S3Object": (
        {
            "AccountId": ACCOUNT,
            "BucketName": "app",
            "BucketArn": "arn:aws:s3:::app",
            "Object": {"Key": "object"},
        },
        [ek.CONTAINS],
    ),
    "SAMLProvider": ({"Arn": ROOT, "AccountId": ACCOUNT}, []),
    "SAMLServiceProvider": (SAML_TARGET, SAML_EDGES),
    "SAMLIssuer": (SAML_TARGET, []),
    "SAMLAssertionConsumerService": (SAML_TARGET, []),
    "SAMLAccountResolutionRule": ({**SAML_TARGET, "name_format": "unused"}, []),
    "SAMLAccountResolutionField": (SAML_TARGET, []),
    "SSMParameter": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "Parameter": {"Name": "app", "ARN": ROOT},
        },
        [],
    ),
    "SSMManagedInstance": (
        {
            "AccountId": ACCOUNT,
            "Region": "us-east-1",
            "InstanceInformation": {"InstanceId": "i-1"},
        },
        [],
    ),
    "User": (
        {
            "UserName": "app",
            "UserId": "u-1",
            "Arn": ROOT,
            "Path": "/",
            "GroupList": ["app"],
            "AccountId": ACCOUNT,
        },
        [],
    ),
}


class InventoryLookup(Lookup):
    def external_role_trust_accounts(self, account):
        return [ACCOUNT, "210987654321"]

    def account_permission_rows(self, account):
        from openhound_aws.permissions.types import AccountPermissionRows

        return AccountPermissionRows([], [], [], [], [], [], [], [], [])

    def iter_kms_evaluation_contexts_for_account(self, account):
        return iter(())

    def iter_resource_permission_contexts_for_account(self, account, *, resource_types):
        return iter(())

    def iam_principals_for_account(self, account):
        return []

    def iter_s3_conversion_partitions_for_account(self, account):
        return iter(())

    def instance_profile_role(self, account, arn):
        return ROLE

    def saml_role_target(self, role_arn, provider_arn, acs_url):
        return ("https://idp.example.test", None)

    def eks_irsa_roles(self, arn):
        return [(ROLE, "https://oidc.example.com", "")]

    def organization_policy_accounts(self, policy_type, policy_id):
        return [ACCOUNT]

    def group(self, account, name):
        return ROOT


def test_asset_inventory_is_complete():
    # Importing the model package is the same registration path as conversion.
    from openhound_aws import models

    assert {model.__name__ for model in app.assets} == set(ASSET_ROWS)
    for name in models.__all__:
        model = getattr(models, name)
        if issubclass(model, BaseAsset):
            assert model in app.assets, name
        else:
            assert not hasattr(model, "edges"), name


@pytest.mark.parametrize("name", ASSET_ROWS)
def test_registered_asset_conversion_has_no_self_edges(name, caplog):
    import openhound_aws.models  # noqa: F401

    model = next(model for model in app.assets if model.__name__ == name)
    row, expected_kinds = ASSET_ROWS[name]

    def context(asset):
        asset._lookup = InventoryLookup()

    asset = model.model_validate(row)
    context(asset)
    raw = list(model.edges.fget.__wrapped__(asset) or ())
    assert_no_self_edges([asdict(edge) for edge in raw])
    emitted = edges(_generate_graph_content([row], model, 2, context))
    assert not caplog.records
    assert_no_self_edges(emitted)
    assert [edge["kind"] for edge in emitted] == expected_kinds


def synthetic_asset(stream):
    isolated = type(app)("self_edge_test")

    @isolated.asset()
    class SyntheticGraph(BaseAsset):
        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            return stream

    return SyntheticGraph


def test_conformance_and_declared_edge_kinds_preserve_properties():
    from pathlib import Path

    import yaml

    from openhound_aws.graph import Edge, EdgePath, PermissionEdgeProperties

    fixture = yaml.safe_load(
        Path(__file__).with_name("opengraph").joinpath("aws.ogtest.yaml").read_text()
    )

    def kinds(value):
        if isinstance(value, dict):
            if isinstance(value.get("kind"), str):
                yield value["kind"]
            for item in value.values():
                yield from kinds(item)
        elif isinstance(value, list):
            for item in value:
                yield from kinds(item)

    declared = {definition.kind for definition in app.edges}
    edge_kinds = {value for value in vars(ek).values() if isinstance(value, str)}
    conformance = set(kinds(fixture["expectations"])) & edge_kinds
    selected = declared | conformance
    assert ek.CAN_ASSUME_ROLE in conformance
    assert ek.TRUSTED_BY in conformance
    valid = []
    stream = []
    for kind in sorted(selected):
        for traversable in (False, True):
            for composed in (False, True):
                properties = PermissionEdgeProperties(
                    is_traversable=traversable,
                    composed=composed,
                    conditions='[{"condition":"retained"}]',
                    has_conditions=True,
                    trust_policy_conditions='{"StringEquals":{"key":"value"}}',
                    has_trust_policy_conditions=True,
                    composite_components='[{"action":"iam:PassRole"}]',
                )
                stream.append(
                    Edge(kind, EdgePath("id", ROLE), EdgePath("id", ROLE), properties)
                )
                for start, end in ((ROLE, OTHER), (OTHER, ROLE)):
                    edge = Edge(
                        kind, EdgePath("id", start), EdgePath("id", end), properties
                    )
                    stream.append(edge)
                    valid.append(asdict(edge))
    emitted = edges(convert([{}], synthetic_asset(iter(stream)), batch_size=3))
    assert_no_self_edges(emitted)
    assert emitted == valid
    assert len(emitted) >= len(selected) * 8


@pytest.mark.parametrize("stream_kind", ["empty", "none", "all_loops"])
def test_empty_and_all_self_graphs_continue_normally(stream_kind):
    from openhound_aws.graph import Edge, EdgePath

    stream = {
        "empty": iter(()),
        "none": None,
        "all_loops": (
            Edge(ek.TRUSTS, EdgePath("id", ROLE), EdgePath("id", ROLE))
            for _ in range(10)
        ),
    }[stream_kind]
    assert convert([{}], synthetic_asset(stream), batch_size=1) == []


def test_filter_streams_one_shot_edges_without_prefetching():
    from openhound_aws.graph import Edge, EdgePath

    consumed = []

    def stream():
        for index in range(10_000):
            consumed.append(index)
            yield Edge(ek.TRUSTS, EdgePath("id", ROLE), EdgePath("id", ROLE))
            yield Edge(ek.TRUSTS, EdgePath("id", ROLE), EdgePath("id", str(index)))

    model = synthetic_asset(stream())
    batches = _generate_graph_content([{}], model, 1)
    first = next(batches)
    assert consumed == [0]
    assert edges([first])[0]["end"]["value"] == "0"
    assert len(edges(batches)) == 9_999
    assert len(consumed) == 10_000


def test_conditional_paths_do_not_confuse_property_text_with_node_identity():
    from openhound.core.models.entries_dataclass import PropertyMatch

    from openhound_aws.graph import ConditionalEdgePath, Edge, EdgePath
    from openhound_aws.kinds import nodes as nk

    expected = [
        Edge(
            ek.K8S_MANAGED_BY,
            ConditionalEdgePath(nk.K8S_CLUSTER, [PropertyMatch("name", ROLE)]),
            EdgePath("id", ROLE),
        ),
        Edge(
            ek.K8S_MEMBER_OF,
            EdgePath("id", ROLE),
            ConditionalEdgePath(nk.K8S_GROUP, [PropertyMatch("name", ROLE)]),
        ),
        Edge(ek.TRUSTS, EdgePath("id", ROLE), EdgePath("id", OTHER)),
    ]
    assert edges(convert([{}], synthetic_asset(iter(expected)))) == [
        asdict(edge) for edge in expected
    ]


def test_eks_projector_cannot_bypass_output_filter():
    from openhound_aws.permissions.eks_compositions import (
        EKSAuthorizationCandidate,
        eks_permission_edge,
    )
    from openhound_aws.permissions.types import PermissionEdgeCandidate

    def candidate(target):
        return EKSAuthorizationCandidate(
            PermissionEdgeCandidate(
                ROLE,
                target,
                "iam:role",
                ek.CAN_ASSUME_ROLE_VIA_POD_IDENTITY,
                composed=True,
                traversable=True,
            ),
            authorization_targets="cluster",
            authorization_actions="eks:CreatePodIdentityAssociation",
            cluster_arns=("cluster",),
        )

    valid = eks_permission_edge(candidate(OTHER))
    emitted = edges(
        convert(
            [{}], synthetic_asset(iter([eks_permission_edge(candidate(ROLE)), valid]))
        )
    )
    assert_no_self_edges(emitted)
    assert emitted == [asdict(valid)]


def test_disabled_kubernetes_helpers_remain_disjoint_from_aws_node_kinds():
    from openhound_aws.kinds import nodes as nk
    from openhound_aws.models.eks import EKSAccessEntry, EKSCluster
    from openhound_aws.models.pod_identity import EKSPodIdentity

    cluster = EKSCluster.model_validate(ASSET_ROWS["EKSCluster"][0])
    managed = list(cluster._managed_by_edges)
    assert managed[0].start.kind == nk.K8S_CLUSTER
    assert managed[0].start.kind not in cluster.as_node.kinds
    assert managed[0].end.value == cluster.as_node.id

    access = EKSAccessEntry.model_validate(
        {
            **ASSET_ROWS["EKSAccessEntry"][0],
            "policies": [
                {
                    "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy",
                    "accessScope": {"type": "cluster", "namespaces": []},
                }
            ],
        }
    )
    membership = list(access._access_policy_edges)
    assert membership
    assert all(edge.end.kind == nk.K8S_GROUP for edge in membership)
    assert list(access.edges) == []

    pod = EKSPodIdentity.model_validate(
        {
            **ASSET_ROWS["EKSPodIdentity"][0],
            "serviceAccount": "app",
            "namespace": "default",
        }
    )
    assert pod._aws_to_kube.end.kind == nk.K8S_SERVICE_ACCOUNT
    assert pod._aws_to_kube.start.value == ROLE
    assert list(pod.edges) == []


def test_account_dispatcher_filters_permissions_after_projection():
    from openhound_aws.models.account import Account
    from openhound_aws.permissions.types import AccountPermissionRows

    class AccountLookup(InventoryLookup):
        def account_permission_rows(self, account):
            def rows(action):
                return [
                    (ROLE, ACCOUNT, action, target, ACCOUNT, "iam:role", True, "")
                    for target in (ROLE, OTHER)
                ]

            return AccountPermissionRows(
                standard=rows("iam:AttachRolePolicy"),
                principal=[],
                eks=[],
                role=rows("sts:AssumeRole"),
                kms=[],
                lambda_=[],
                ec2=[],
                ssm=[],
                s3=[],
            )

    def context(asset):
        asset._lookup = AccountLookup()

    emitted = edges(
        _generate_graph_content([{"AccountId": ACCOUNT}], Account, 1, context)
    )
    assert_no_self_edges(emitted)
    assert [(edge["kind"], edge["end"]["value"]) for edge in emitted] == [
        (ek.HAS_EXTERNAL_ROLE_TRUST, account_node_id("210987654321")),
        (ek.CAN_ATTACH_ROLE_POLICY, OTHER),
        (ek.CAN_ASSUME_ROLE, OTHER),
    ]


def test_principal_composites_preserve_evidence_without_creating_self_edges():
    from openhound_aws.models.account import Account
    from openhound_aws.permissions.dispatcher import (
        AccountProjectionContext,
        account_principal_permission_edges,
    )
    from openhound_aws.permissions.types import AccountPermissionRows

    class PrincipalLookup(InventoryLookup):
        def principal_policy_relationships(self, account):
            return ()

        def role_trusted_services(self, account):
            return ()

        def account_permission_rows(self, account):
            principal = [
                (ROLE, ACCOUNT, action, target, ACCOUNT, "iam:role", False, "")
                for target in (ROLE, OTHER)
                for action in ("sts:AssumeRole", "iam:UpdateAssumeRolePolicy")
            ]
            principal.append(
                (
                    ROLE,
                    ACCOUNT,
                    "sts:GetSessionToken",
                    f"arn:aws:sts::{ACCOUNT}:session-token/*",
                    ACCOUNT,
                    "sts:session-token",
                    False,
                    "",
                )
            )
            return AccountPermissionRows([], principal, [], [], [], [], [], [], [])

    lookup = PrincipalLookup()
    candidates = list(
        account_principal_permission_edges(
            AccountProjectionContext(ACCOUNT, lookup),
            lookup.account_permission_rows(ACCOUNT).principal,
        )
    )
    assert_no_self_edges([asdict(edge) for edge in candidates])

    def context(asset):
        asset._lookup = lookup

    emitted = edges(
        _generate_graph_content([{"AccountId": ACCOUNT}], Account, 1, context)
    )
    assert_no_self_edges(emitted)
    assert [(edge["kind"], edge["end"]["value"]) for edge in emitted] == [
        (ek.HAS_EXTERNAL_ROLE_TRUST, account_node_id("210987654321")),
        (ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME, OTHER),
    ]


def test_raw_role_trust_excludes_self_in_both_directions():
    row = dict(
        ASSET_ROWS["Role"][0],
        Arn=ROLE,
        AssumeRolePolicyDocument={
            "Statement": {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"AWS": [ROLE, OTHER]},
            }
        },
    )
    role = Role.model_validate(row)
    role._lookup = Lookup()
    raw = list(role._aws_principal_trust_edges)
    assert [(edge.kind, edge.start.value, edge.end.value) for edge in raw] == [
        (ek.TRUSTS, ROLE, OTHER),
        (ek.TRUSTED_BY, OTHER, ROLE),
    ]


def test_raw_finalized_permissions_exclude_self():
    rows = [
        (ROLE, ACCOUNT, "iam:AttachRolePolicy", target, ACCOUNT, "iam:role", True, "")
        for target in (ROLE, OTHER)
    ]
    raw = list(finalized_permission_edges(rows, "iam:role"))
    assert raw
    assert_no_self_edges([asdict(edge) for edge in raw])


def test_safety_net_warns_with_emitter_and_kind(caplog):
    from openhound_aws.graph import Edge, EdgePath

    model = synthetic_asset(
        iter([Edge(ek.TRUSTS, EdgePath("id", ROLE), EdgePath("id", ROLE))])
    )
    assert list(model().edges) == []
    assert len(caplog.records) == 1
    assert caplog.records[0].levelname == "WARNING"
    assert "SyntheticGraph" in caplog.text
    assert ek.TRUSTS in caplog.text


@pytest.mark.parametrize("kind", ["trust", "oidc", "saml"])
def test_raw_principal_compositions_require_a_distinct_role_target(kind):
    from openhound_aws.permissions.principal_compositions import PrincipalCompositions
    from openhound_aws.permissions.types import ProvisionalPermission

    class CompositionLookup(InventoryLookup):
        def principal_policy_relationships(self, account):
            return ()

    actions = [
        ("iam:UpdateAssumeRolePolicy", ROLE, "iam:role"),
        ("iam:UpdateAssumeRolePolicy", OTHER, "iam:role"),
    ]
    if kind == "trust":
        actions.extend(
            ("sts:AssumeRole", target, "iam:role") for target in (ROLE, OTHER)
        )
    else:
        action = {
            "oidc": "iam:CreateOpenIDConnectProvider",
            "saml": "iam:CreateSAMLProvider",
        }[kind]
        actions.append((action, ROOT, "aws:account"))
    permissions = tuple(
        ProvisionalPermission(
            principal_arn=ROLE,
            principal_account_id=ACCOUNT,
            action=action,
            resource_arn=target,
            resource_account_id=ACCOUNT,
            resource_type=resource_type,
            resource_has_policy=False,
        )
        for action, target, resource_type in actions
    )
    compositions = PrincipalCompositions(CompositionLookup(), ROLE, permissions)
    candidates = list(
        compositions.trust_update_candidates
        if kind == "trust"
        else compositions.provider_escalation_candidates
    )
    assert candidates
    assert all(candidate.resource_arn == OTHER for candidate in candidates)
    assert compositions.index.by_resource[ROLE]
