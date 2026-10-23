from types import SimpleNamespace

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.models.policy import Policy
from openhound_aws.resources.iam import (
    _policy_account_id,
    _unique_aws_managed_policies,
)

ACCOUNT_ID = "123456789012"


def test_aws_managed_policy_is_canonicalized() -> None:
    policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    policy = Policy.model_validate(
        {
            "PolicyName": "AdministratorAccess",
            "PolicyId": "ANPAADMIN",
            "Arn": policy_arn,
            "Path": "/",
            "DefaultVersionId": "v1",
            "IsAttachable": True,
            "CreateDate": "2024-01-01T00:00:00Z",
            "AccountId": "aws",
            "IsAWSManaged": True,
            "PolicyDocument": {"Version": "2012-10-17", "Statement": []},
        }
    )
    node = policy.as_node

    assert node.properties.account_id == "aws"
    assert node.properties.environmentid == account_node_id("aws")
    assert ek.CONTAINS not in [edge.kind for edge in policy.edges]


def test_aws_managed_policy_collection_keeps_one_canonical_arn() -> None:
    ctx = SimpleNamespace(account_id=ACCOUNT_ID)
    policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"

    assert _policy_account_id(policy_arn, ctx) == "aws"
    assert (
        _policy_account_id(f"arn:aws:iam::{ACCOUNT_ID}:policy/CustomerManaged", ctx)
        == ACCOUNT_ID
    )

    keep = _unique_aws_managed_policies()
    policy = {"Arn": policy_arn, "IsAWSManaged": True}
    assert keep(policy) is True
    assert keep(policy) is False
