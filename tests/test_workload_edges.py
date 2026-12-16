import json
from dataclasses import asdict
from datetime import UTC, datetime

import pytest
from openhound.core.asset import BaseAsset
from openhound.core.models.entries_dataclass import EdgePath
from openhound.sources.opengraph.source import _generate_graph_content

from openhound_aws.graph import (
    TRAVERSABLE_EDGE_METADATA,
    Edge,
    EdgeProperties,
    PermissionEdgeProperties,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.models.cloudformation import CloudFormationStackSet
from openhound_aws.models.ec2_instance import EC2Instance
from openhound_aws.models.eks import EKSCluster
from openhound_aws.models.gaad import AADRole
from openhound_aws.models.pod_identity import EKSPodIdentity

ACCOUNT_ID = "123456789012"
INSTANCE_PROFILE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/application-server"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/application-server"
CLUSTER_ARN = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/application"


class InstanceProfileLookup:
    def instance_profile_role(
        self, account_id: str, instance_profile_arn: str
    ) -> str | None:
        assert account_id == ACCOUNT_ID
        assert instance_profile_arn == INSTANCE_PROFILE_ARN
        return ROLE_ARN


class EKSRuntimeLookup:
    def eks_irsa_roles(self, cluster_arn: str) -> list[tuple[str, str, str]]:
        assert cluster_arn == CLUSTER_ARN
        issuer = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
        conditions = (
            '{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:aud":'
            '"sts.amazonaws.com","oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:sub":'
            '"system:serviceaccount:default:workload"}}'
        )
        return [(ROLE_ARN, issuer, conditions)]


class EmptyResourcePermissionLookup:
    pass


def test_authorization_details_role_preserves_instance_profile_arns() -> None:
    role = AADRole.model_validate(
        {
            "RoleName": "application-server",
            "RoleId": "AROAAPPLICATION",
            "Arn": ROLE_ARN,
            "Path": "/",
            "CreateDate": datetime(2024, 1, 1, tzinfo=UTC),
            "InstanceProfileList": [{"Arn": INSTANCE_PROFILE_ARN}],
        }
    )

    assert role.instance_profile_list[0].arn == INSTANCE_PROFILE_ARN
    assert role.model_dump(by_alias=True)["InstanceProfileList"] == [
        {"Arn": INSTANCE_PROFILE_ARN}
    ]


def test_ec2_instance_emits_runs_as_for_resolved_instance_profile() -> None:
    instance = EC2Instance.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Arn": f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-1234567890",
            "Instance": {
                "InstanceId": "i-1234567890",
                "IamInstanceProfile": {"Arn": INSTANCE_PROFILE_ARN},
            },
        }
    )
    instance._lookup = InstanceProfileLookup()

    edges = list(instance.edges)

    assert [edge.kind for edge in edges] == [ek.CONTAINS, ek.RUNS_AS]
    assert edges[1].start.value == instance.as_node.id
    assert edges[1].end.value == ROLE_ARN


def test_ec2_instance_preserves_root_device_name() -> None:
    instance = EC2Instance.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Arn": f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-ebs",
            "Instance": {
                "InstanceId": "i-ebs",
                "RootDeviceName": "/dev/xvda",
                "BlockDeviceMappings": [
                    {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-1"}}
                ],
            },
        }
    )

    assert instance.instance.root_device_name == "/dev/xvda"
    assert instance.model_dump(by_alias=True)["Instance"]["RootDeviceName"] == (
        "/dev/xvda"
    )


def test_cloudformation_stack_set_emits_account_containment() -> None:
    stack_set = CloudFormationStackSet.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "StackSet": {
                "StackSetName": "application",
                "StackSetARN": (
                    f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:"
                    "stackset/application:12345678"
                ),
            },
        }
    )
    stack_set._lookup = EmptyResourcePermissionLookup()

    edges = list(stack_set.edges)

    assert len(edges) == 1
    assert edges[0].kind == ek.CONTAINS
    assert edges[0].start.value == account_node_id(ACCOUNT_ID)
    assert edges[0].end.value == stack_set.as_node.id


def test_eks_cluster_emits_irsa_role_edge() -> None:
    cluster = EKSCluster.model_validate(
        {
            "name": "application",
            "arn": CLUSTER_ARN,
            "accountId": ACCOUNT_ID,
            "region": "us-east-1",
            "identity": {
                "oidc": {
                    "issuer": "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
                }
            },
        }
    )
    cluster._lookup = EKSRuntimeLookup()

    edges = list(cluster.edges)

    irsa = next(edge for edge in edges if edge.kind == ek.CAN_ASSUME_ROLE_VIA_IRSA)
    assert irsa.start.value == cluster.as_node.id
    assert irsa.end.value == ROLE_ARN
    assert irsa.properties.is_traversable is True
    assert irsa.properties.has_conditions is False
    assert irsa.properties.has_trust_policy_conditions is True
    assert irsa.properties.trust_policy_conditions != ""
    assert irsa.properties.oidc_issuer == (
        "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
    )
    assert irsa.properties.irsa_subject == '"system:serviceaccount:default:workload"'
    assert irsa.properties.irsa_subject_operator == "StringEquals"
    assert irsa.properties.irsa_audience == '"sts.amazonaws.com"'
    assert irsa.properties.is_scoped is True
    assert "description" not in vars(irsa.properties)
    assert "exploitation" not in vars(irsa.properties)


def test_pod_identity_emits_cluster_to_role_assumption_edge() -> None:
    association = EKSPodIdentity.model_validate(
        {
            "clusterName": "application",
            "clusterArn": CLUSTER_ARN,
            "associationArn": (
                f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:podidentityassociation/"
                "application/a-123"
            ),
            "associationId": "a-123",
            "roleArn": ROLE_ARN,
            "serviceAccount": "workload",
            "namespace": "default",
        }
    )

    edges = list(association.edges)

    assert [edge.kind for edge in edges] == [ek.CAN_ASSUME_ROLE_VIA_POD_IDENTITY]
    assert edges[0].start.value == CLUSTER_ARN
    assert edges[0].end.value == ROLE_ARN
    assert edges[0].properties.is_traversable is True
    assert "description" not in vars(edges[0].properties)
    assert "exploitation" not in vars(edges[0].properties)


@pytest.mark.parametrize("kind", [*TRAVERSABLE_EDGE_METADATA, ek.TRUSTS])
def test_edge_conversion_omits_guidance_and_preserves_evidence(kind: str) -> None:
    traversable = kind in TRAVERSABLE_EDGE_METADATA
    components = json.dumps([{"action": "iam:PassRole", "source": ROLE_ARN}])
    conditions = json.dumps({"StringEquals": {"aws:RequestedRegion": "us-east-1"}})
    properties = PermissionEdgeProperties(
        is_traversable=traversable,
        composed=True,
        composite_components=components,
        methods='[{"service": "lambda"}]',
        services="lambda",
        conditions=conditions,
        has_conditions=True,
        allow_sources='[{"policy": "example"}]',
    )

    class EvidenceAsset(BaseAsset):
        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            yield Edge(
                kind, EdgePath("id", ROLE_ARN), EdgePath("id", CLUSTER_ARN), properties
            )

    contents = list(_generate_graph_content([{}], EvidenceAsset, 1))
    emitted = [
        edge
        for item in contents
        if item["graph"]["entity_type"] == "edge"
        for edge in item["graph"]["content"]
    ]
    assert len(emitted) == 1
    serialized = json.loads(json.dumps(emitted[0]))
    assert serialized["kind"] == kind
    assert serialized["start"]["value"] == ROLE_ARN
    assert serialized["end"]["value"] == CLUSTER_ARN
    actual = serialized["properties"]
    assert "description" not in actual
    assert "exploitation" not in actual
    assert actual["composite_components"] == components
    assert actual["conditions"] == conditions
    assert actual["has_conditions"] is True
    assert actual["composed"] is True
    assert actual["methods"] == properties.methods
    assert actual["services"] == "lambda"
    assert actual["allow_sources"] == properties.allow_sources
    assert actual["is_traversable"] == traversable
    assert "traversable" not in actual
    assert actual["required_edges"] == (
        TRAVERSABLE_EDGE_METADATA[kind]["required_edges"] if traversable else []
    )


def test_default_edge_properties_omit_guidance() -> None:
    assert asdict(EdgeProperties()) == {
        "composed": False,
        "is_traversable": False,
        "required_edges": [],
    }


def test_required_edges_are_independent_for_each_edge() -> None:
    def edge() -> Edge:
        return Edge(
            ek.CAN_CREATE_AND_PASS_ADMIN_ROLE,
            EdgePath("id", ROLE_ARN),
            EdgePath("id", CLUSTER_ARN),
            EdgeProperties(is_traversable=True),
        )

    first, second = edge(), edge()
    expected = list(second.properties.required_edges)
    assert expected
    first.properties.required_edges.clear()
    assert second.properties.required_edges == expected
    assert edge().properties.required_edges == expected
