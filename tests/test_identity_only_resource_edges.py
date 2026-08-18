
import pytest

from openhound_aws.kinds import edges as ek
from openhound_aws.models.cloudformation import (
    CloudFormationStack,
    CloudFormationStackSet,
)
from openhound_aws.models.ec2_instance import EC2Instance
from openhound_aws.models.group import Group
from openhound_aws.models.oidc_provider import OIDCProvider
from openhound_aws.models.policy import Policy
from openhound_aws.models.role import Role
from openhound_aws.models.saml_provider import SAMLProvider
from openhound_aws.models.ssm import SSMParameter
from openhound_aws.models.user import User


ACCOUNT_ID = "123456789012"
PRINCIPAL_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/operator"


def finalized_permission_row(asset, action: str) -> tuple:
    return finalized_permission_target_row(action, asset.arn, asset.resource_type)


def finalized_permission_target_row(
    action: str,
    resource_arn: str,
    resource_type: str,
) -> tuple:
    return (
        PRINCIPAL_ARN,
        ACCOUNT_ID,
        action,
        resource_arn,
        ACCOUNT_ID,
        resource_type,
        False,
        "",
    )

@pytest.mark.parametrize(
    ("asset", "action", "edge_kind"),
    [
        (
            Group.model_validate(
                {
                    "GroupName": "admins",
                    "GroupId": "AGPAADMINS",
                    "Arn": f"arn:aws:iam::{ACCOUNT_ID}:group/admins",
                    "Path": "/",
                    "CreateDate": "2024-01-01T00:00:00Z",
                    "AccountId": ACCOUNT_ID,
                }
            ),
            "iam:DeleteGroup",
            ek.CAN_DELETE_GROUP,
        ),
        (
            Policy.model_validate(
                {
                    "PolicyName": "Operators",
                    "PolicyId": "ANPAOPERATORS",
                    "Arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/Operators",
                    "Path": "/",
                    "DefaultVersionId": "v1",
                    "IsAttachable": True,
                    "CreateDate": "2024-01-01T00:00:00Z",
                    "AccountId": ACCOUNT_ID,
                    "IsAWSManaged": False,
                    "PolicyDocument": {"Statement": []},
                }
            ),
            "iam:CreatePolicyVersion",
            ek.CAN_CREATE_POLICY_VERSION,
        ),
        (
            OIDCProvider.model_validate(
                {
                    "Arn": (
                        f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/"
                        "token.actions.githubusercontent.com"
                    ),
                    "AccountId": ACCOUNT_ID,
                }
            ),
            "iam:DeleteOpenIDConnectProvider",
            ek.CAN_DELETE_OIDC_PROVIDER,
        ),
        (
            SAMLProvider.model_validate(
                {
                    "Arn": f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/CorpSSO",
                    "AccountId": ACCOUNT_ID,
                }
            ),
            "iam:UpdateSAMLProvider",
            ek.CAN_UPDATE_SAML_PROVIDER,
        ),
    ],
)
def test_identity_only_iam_target_model_projects_permission_edge(
    asset,
    action: str,
    edge_kind: str,
) -> None:
    edges = list(
        type(asset).identity_final_permission_edges(
            (finalized_permission_row(asset, action),)
        )
    )

    assert [edge.kind for edge in edges] == [edge_kind]
    assert edges[0].start.value == PRINCIPAL_ARN
    assert edges[0].end.value == asset.arn


@pytest.mark.parametrize(
    ("model", "action", "resource_arn", "edge_kind"),
    [
        (
            Role,
            "iam:DeleteRole",
            f"arn:aws:iam::{ACCOUNT_ID}:role/application",
            ek.CAN_DELETE_ROLE,
        ),
        (
            User,
            "iam:DeleteUser",
            f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
            ek.CAN_DELETE_USER,
        ),
    ],
)
def test_concrete_iam_principal_target_projects_permission_edge(
    model,
    action: str,
    resource_arn: str,
    edge_kind: str,
) -> None:
    edges = list(
        model.identity_final_permission_edges(
            (
                finalized_permission_target_row(
                    action,
                    resource_arn,
                    model.resource_type,
                ),
            )
        )
    )

    assert [edge.kind for edge in edges] == [edge_kind]
    assert edges[0].end.value == resource_arn


@pytest.mark.parametrize(
    ("model", "action", "resource_arn"),
    [
        (
            Role,
            "iam:CreateRole",
            f"arn:aws:iam::{ACCOUNT_ID}:role/*",
        ),
        (
            Role,
            "iam:DeleteRole",
            f"arn:aws:iam::{ACCOUNT_ID}:role/*",
        ),
        (
            User,
            "iam:CreateUser",
            f"arn:aws:iam::{ACCOUNT_ID}:user/*",
        ),
        (
            User,
            "iam:DeleteUser",
            f"arn:aws:iam::{ACCOUNT_ID}:user/*",
        ),
    ],
)
def test_lookup_only_iam_principal_wildcard_does_not_project_permission_edge(
    model,
    action: str,
    resource_arn: str,
) -> None:
    edges = list(
        model.identity_final_permission_edges(
            (
                finalized_permission_target_row(
                    action,
                    resource_arn,
                    model.resource_type,
                ),
            )
        )
    )

    assert edges == []


def test_service_linked_role_mutations_do_not_project_permission_edges() -> None:
    service_linked_role_arn = (
        f"arn:aws:iam::{ACCOUNT_ID}:role/aws-service-role/"
        "access-analyzer.amazonaws.com/AWSServiceRoleForAccessAnalyzer"
    )
    rows = tuple(
        finalized_permission_target_row(
            action,
            service_linked_role_arn,
            Role.resource_type,
        )
        for action in (
            "iam:AttachRolePolicy",
            "iam:DeleteRole",
            "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteRolePolicy",
            "iam:DetachRolePolicy",
            "iam:PutRolePermissionsBoundary",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
        )
    )

    assert list(Role.identity_final_permission_edges(rows)) == []


@pytest.mark.parametrize(
    ("asset", "action", "edge_kind"),
    [
        (
            CloudFormationStack.model_validate(
                {
                    "AccountId": ACCOUNT_ID,
                    "Region": "us-east-1",
                    "Stack": {
                        "StackId": (
                            f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:"
                            "stack/application/stack-id"
                        ),
                        "StackName": "application",
                    },
                }
            ),
            "cloudformation:UpdateStack",
            ek.CAN_UPDATE_CLOUD_FORMATION_STACK,
        ),
        (
            CloudFormationStackSet.model_validate(
                {
                    "AccountId": ACCOUNT_ID,
                    "Region": "us-east-1",
                    "StackSet": {
                        "StackSetName": "application",
                        "StackSetARN": (
                            f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:"
                            "stackset/application:stack-set-id"
                        ),
                    },
                }
            ),
            "cloudformation:UpdateStackSet",
            ek.CAN_UPDATE_CLOUD_FORMATION_STACK_SET,
        ),
        (
            EC2Instance.model_validate(
                {
                    "AccountId": ACCOUNT_ID,
                    "Region": "us-east-1",
                    "Arn": (f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-example"),
                    "Instance": {"InstanceId": "i-example"},
                }
            ),
            "ec2:TerminateInstances",
            ek.CAN_TERMINATE_INSTANCES,
        ),
    ],
)
def test_identity_only_service_target_projects_permission_edge(
    asset,
    action: str,
    edge_kind: str,
) -> None:
    edges = list(
        type(asset).identity_final_permission_edges(
            (finalized_permission_row(asset, action),)
        )
    )
    permission_edges = [edge for edge in edges if edge.kind == edge_kind]

    assert len(permission_edges) == 1
    assert permission_edges[0].start.value == PRINCIPAL_ARN
    assert permission_edges[0].end.value == asset.arn


def test_ssm_parameter_projects_identity_final_delete_edge() -> None:
    parameter = SSMParameter.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Parameter": {
                "Name": "/application/config",
                "ARN": (
                    f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/application/config"
                ),
            },
        }
    )

    edges = list(
        SSMParameter.identity_final_permission_edges(
            (finalized_permission_row(parameter, "ssm:DeleteParameter"),)
        )
    )

    assert [edge.kind for edge in edges] == [ek.CAN_DELETE_PARAMETER]
    assert edges[0].start.value == PRINCIPAL_ARN
    assert edges[0].end.value == parameter.arn


def test_cloudformation_change_set_requires_both_actions() -> None:
    stack = CloudFormationStack.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Stack": {
                "StackId": (
                    f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:"
                    "stack/application/stack-id"
                ),
                "StackName": "application",
            },
        }
    )
    create_only_edges = list(
        type(stack).identity_final_permission_edges(
            (finalized_permission_row(stack, "cloudformation:CreateChangeSet"),)
        )
    )
    create_only_kinds = {edge.kind for edge in create_only_edges}
    assert ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET in create_only_kinds
    assert ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET not in create_only_kinds
    assert ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET not in create_only_kinds

    edges = list(
        type(stack).identity_final_permission_edges(
            (
                finalized_permission_row(stack, "cloudformation:CreateChangeSet"),
                finalized_permission_row(stack, "cloudformation:ExecuteChangeSet"),
            )
        )
    )
    composite = next(
        edge
        for edge in edges
        if edge.kind == ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET
    )
    assert {
        ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET,
        ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET,
    }.issubset(edge.kind for edge in edges)
    assert composite.start.value == PRINCIPAL_ARN
    assert composite.end.value == stack.arn
    assert composite.properties.composed is True
    assert composite.properties.is_traversable is True


def _ec2_instance(*, ebs_root: bool = True) -> EC2Instance:
    mappings = [
        {
            "DeviceName": "/dev/xvda" if ebs_root else "/dev/xvdb",
            "Ebs": {"VolumeId": "vol-example"},
        }
    ]
    return EC2Instance.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Arn": f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-example",
            "Instance": {
                "InstanceId": "i-example",
                "RootDeviceName": "/dev/xvda",
                "BlockDeviceMappings": mappings,
            },
        }
    )
