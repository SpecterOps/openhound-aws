import os


os.environ.setdefault("RUNTIME__LOG_PATH", "/tmp/openhound-test-logs")

from openhound_aws.graph import PropertyMatch, account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models.org_policy import ResourceControlPolicy, ServiceControlPolicy


MANAGEMENT_ACCOUNT_ID = "111111111111"
MEMBER_ACCOUNT_ID = "222222222222"


def _policy_payload(policy_type: str, account_ids: list[str]) -> dict:
    path_type = (
        "service_control_policy"
        if policy_type == "SERVICE_CONTROL_POLICY"
        else "resource_control_policy"
    )
    return {
        "AccountId": MANAGEMENT_ACCOUNT_ID,
        "Id": "p-test",
        "Arn": (
            f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:"
            f"policy/o-test/{path_type}/p-test"
        ),
        "Name": "TestPolicy",
        "Description": "test policy",
        "Content": '{"Version":"2012-10-17","Statement":[]}',
        "AwsManaged": False,
        "Type": policy_type,
        "Targets": [
            {
                "TargetId": account_ids[0],
                "Arn": f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:account/o-test/{account_ids[0]}",
                "Name": "member",
                "Type": "ACCOUNT",
            }
        ],
        "AccountIds": account_ids,
    }


def test_service_control_policy_node_has_required_base_properties() -> None:
    policy = ServiceControlPolicy.model_validate(
        _policy_payload("SERVICE_CONTROL_POLICY", [MEMBER_ACCOUNT_ID])
    )

    node = policy.as_node

    assert node.kinds == [nk.SERVICE_CONTROL_POLICY]
    assert node.properties.aws_account_id == MANAGEMENT_ACCOUNT_ID
    assert node.properties.aws_region == "global"
    assert node.properties.environmentid == account_node_id(MANAGEMENT_ACCOUNT_ID)
    assert node.properties.policy_id == "p-test"
    assert node.properties.policy_name == "TestPolicy"


def test_service_control_policy_edges_match_accounts_by_account_id() -> None:
    policy = ServiceControlPolicy.model_validate(
        _policy_payload("SERVICE_CONTROL_POLICY", [MEMBER_ACCOUNT_ID])
    )

    edge = list(policy.edges)[0]

    assert edge.kind == ek.HAS_SCP
    assert edge.start.kind == nk.ACCOUNT
    assert edge.start.property_matchers == [
        PropertyMatch(key="account_id", value=MEMBER_ACCOUNT_ID)
    ]
    assert edge.end.value == policy.as_node.id


def test_resource_control_policy_uses_rcp_kind_and_edge() -> None:
    policy = ResourceControlPolicy.model_validate(
        _policy_payload("RESOURCE_CONTROL_POLICY", [MEMBER_ACCOUNT_ID])
    )

    node = policy.as_node
    edge = list(policy.edges)[0]

    assert node.kinds == [nk.RESOURCE_CONTROL_POLICY]
    assert edge.kind == ek.HAS_RCP
    assert edge.start.property_matchers == [
        PropertyMatch(key="account_id", value=MEMBER_ACCOUNT_ID)
    ]
