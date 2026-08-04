import pytest

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.models.org_policy import (
    ResourceControlPolicy,
    ServiceControlPolicy,
)


ACCOUNT_IDS = ["123456789012", "210987654321"]


class OrganizationPolicyLookup:
    def organization_policy_accounts(
        self, policy_eval_type: str, policy_id: str
    ) -> list[str]:
        assert policy_eval_type in {"scp", "rcp"}
        assert policy_id == "p-example"
        return ACCOUNT_IDS


@pytest.mark.parametrize(
    "model, policy_type",
    [
        (ServiceControlPolicy, "SERVICE_CONTROL_POLICY"),
        (ResourceControlPolicy, "RESOURCE_CONTROL_POLICY"),
    ],
)
def test_organization_policy_accepts_dlt_normalized_columns(
    model, policy_type: str
) -> None:
    policy = model.model_validate(
        {
            "account_id": "123456789012",
            "id": "p-example",
            "arn": "arn:aws:organizations::123456789012:policy/o-example/p-example",
            "name": "ExamplePolicy",
            "type": policy_type,
            "targets": [
                {
                    "Arn": "arn:aws:organizations::123456789012:root/o-example/r-root",
                    "Name": "Root",
                    "TargetId": "r-root",
                    "Type": "ROOT",
                }
            ],
            "_dlt_load_id": "load-id",
            "_dlt_id": "row-id",
        }
    )

    assert policy.id == "p-example"
    assert policy.name == "ExamplePolicy"


@pytest.mark.parametrize(
    "model, policy_type, edge_kind",
    [
        (ServiceControlPolicy, "SERVICE_CONTROL_POLICY", ek.HAS_SCP),
        (ResourceControlPolicy, "RESOURCE_CONTROL_POLICY", ek.HAS_RCP),
    ],
)
def test_organization_policy_emits_effective_account_edges(
    model, policy_type: str, edge_kind: str
) -> None:
    policy = model.model_validate(
        {
            "AccountId": ACCOUNT_IDS[0],
            "Id": "p-example",
            "Arn": f"arn:aws:organizations::{ACCOUNT_IDS[0]}:policy/o-example/p-example",
            "Name": "ExamplePolicy",
            "Type": policy_type,
            "Targets": [
                {
                    "Arn": f"arn:aws:organizations::{ACCOUNT_IDS[0]}:root/o-example/r-root",
                    "Name": "Root",
                    "TargetId": "r-root",
                    "Type": "ROOT",
                }
            ],
        }
    )
    policy._lookup = OrganizationPolicyLookup()

    edges = list(policy.edges)

    assert [edge.kind for edge in edges] == [edge_kind, edge_kind]
    assert {edge.start.value for edge in edges} == {
        account_node_id(account_id) for account_id in ACCOUNT_IDS
    }
    assert {edge.end.value for edge in edges} == {policy.as_node.id}
