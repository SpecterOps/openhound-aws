import json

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
from openhound_aws.permissions.ec2_permissions import (
    EC2_VOLUME_SWAP_ACTIONS,
    SSM_MANAGED_INSTANCE_ACTIONS,
)
from openhound_aws.permissions.kms_permissions import KMS_PERMISSION_ACTIONS
from openhound_aws.permissions.ssm_permissions import SSM_PARAMETER_DATA_ACTIONS
from openhound_aws.permissions.types import (
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)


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


class SSMResourcePermissionLookup:
    def __init__(self) -> None:
        self.resource_model_requests: list[tuple[str, frozenset[str]]] = []

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return tuple(
            ProvisionalPermission(
                principal_arn=PRINCIPAL_ARN,
                principal_account_id=ACCOUNT_ID,
                action=action,
                resource_arn=resource_arn,
                resource_account_id=ACCOUNT_ID,
                resource_type="ssm:parameter",
                resource_has_policy=False,
            )
            for action in (
                "ssm:DeleteParameter",
                "ssm:GetParameter",
                "ssm:PutParameter",
            )
        )

    def resource_model_permissions_for_resource(
        self,
        resource_arn: str,
        additional_actions: frozenset[str] = frozenset(),
    ) -> tuple[ProvisionalPermission, ...]:
        self.resource_model_requests.append((resource_arn, additional_actions))
        actions = (
            SSM_PARAMETER_DATA_ACTIONS
            | KMS_PERMISSION_ACTIONS
            | additional_actions
        )
        return tuple(
            permission
            for permission in self.permissions_for_resource(resource_arn)
            if permission.action in actions
        )

    def kms_key(
        self, key_id: str, account_id: str, region: str
    ) -> tuple[str, str | None] | None:
        return None


@pytest.mark.parametrize(
    ("parameter_type", "key_id", "expected_kinds"),
    [
        (
            "String",
            None,
            {
                ek.CAN_GET_PARAMETER,
                ek.CAN_PUT_PARAMETER,
            },
        ),
        (
            "SecureString",
            "alias/aws/ssm",
            {
                ek.CAN_GET_PARAMETER,
                ek.CAN_PUT_PARAMETER,
            },
        ),
        ("SecureString", "alias/application", set()),
    ],
)
def test_ssm_parameter_defers_customer_managed_kms_data_edges(
    parameter_type: str,
    key_id: str | None,
    expected_kinds: set[str],
) -> None:
    parameter = SSMParameter.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Parameter": {
                "Name": "/application/config",
                "ARN": (
                    f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/application/config"
                ),
                "Type": parameter_type,
                "KeyId": key_id,
            },
        }
    )
    lookup = SSMResourcePermissionLookup()
    parameter._lookup = lookup

    edges = list(parameter.edges)
    permission_edges = [edge for edge in edges if edge.kind != ek.CONTAINS]

    assert {edge.kind for edge in permission_edges} == expected_kinds
    assert lookup.resource_model_requests == (
        []
        if key_id == "alias/application"
        else [(parameter.arn, frozenset())]
    )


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


def test_ssm_customer_key_data_edges_require_matching_kms_permission() -> None:
    key_arn = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/example"
    parameter_arn = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/application/config"

    class KMSLookup(SSMResourcePermissionLookup):
        def permissions_for_resource(
            self, resource_arn: str
        ) -> tuple[ProvisionalPermission, ...]:
            if resource_arn == key_arn:
                return tuple(
                    ProvisionalPermission(
                        principal_arn=PRINCIPAL_ARN,
                        principal_account_id=ACCOUNT_ID,
                        action=action,
                        resource_arn=key_arn,
                        resource_account_id=ACCOUNT_ID,
                        resource_type="kms:key",
                        resource_has_policy=True,
                    )
                    for action in ("kms:Decrypt", "kms:Encrypt")
                )
            return super().permissions_for_resource(resource_arn)

        def kms_key(
            self, key_id: str, account_id: str, region: str
        ) -> tuple[str, str | None] | None:
            return key_arn, "CUSTOMER"

        def resource_policy_statements(
            self, resource_arn: str
        ) -> tuple[ResourcePolicyStatementRow, ...]:
            statement = {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                "Action": "kms:*",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:CallerAccount": ACCOUNT_ID,
                        "kms:ViaService": "ssm.us-east-1.amazonaws.com",
                    }
                },
            }
            return (
                ResourcePolicyStatementRow(
                    statement_id="kms:root",
                    policy_eval_type="resource",
                    policy_resource_arn=key_arn,
                    resource_type="kms:key",
                    resource_account_id=ACCOUNT_ID,
                    statement_json=json.dumps(statement),
                    effect="Allow",
                    principal_json=json.dumps(statement["Principal"]),
                    condition=json.dumps(statement["Condition"]),
                    has_action=True,
                    has_not_action=False,
                    has_resource=True,
                    has_not_resource=False,
                ),
            )

        def principal_condition_values(
            self, principal_arn: str
        ) -> tuple[str, str, str | None, str | None]:
            return ACCOUNT_ID, "Role", None, None

        def account_organization(self, account_id: str):
            return None

    parameter = SSMParameter.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Parameter": {
                "Name": "/application/config",
                "ARN": parameter_arn,
                "Type": "SecureString",
                "KeyId": key_arn,
            },
        }
    )
    parameter._lookup = KMSLookup()

    permission_edges = [edge for edge in parameter.edges if edge.kind != ek.CONTAINS]

    assert {edge.kind for edge in permission_edges} == {
        ek.CAN_GET_PARAMETER,
        ek.CAN_PUT_PARAMETER,
    }
    assert all(
        edge.properties.composed
        for edge in permission_edges
        if edge.kind in {ek.CAN_GET_PARAMETER, ek.CAN_PUT_PARAMETER}
    )


class CompositeResourcePermissionLookup:
    def __init__(
        self,
        actions: tuple[str, ...],
        resource_type: str,
        *,
        ssm_managed: bool = False,
    ) -> None:
        self.actions = actions
        self.resource_type = resource_type
        self.ssm_managed = ssm_managed
        self.resource_model_requests: list[tuple[str, frozenset[str]]] = []

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return tuple(
            ProvisionalPermission(
                principal_arn=PRINCIPAL_ARN,
                principal_account_id=ACCOUNT_ID,
                action=action,
                resource_arn=resource_arn,
                resource_account_id=ACCOUNT_ID,
                resource_type=self.resource_type,
                resource_has_policy=False,
            )
            for action in self.actions
        )

    def resource_model_permissions_for_resource(
        self,
        resource_arn: str,
        additional_actions: frozenset[str] = frozenset(),
    ) -> tuple[ProvisionalPermission, ...]:
        self.resource_model_requests.append((resource_arn, additional_actions))
        actions = SSM_MANAGED_INSTANCE_ACTIONS | additional_actions
        return tuple(
            permission
            for permission in self.permissions_for_resource(resource_arn)
            if permission.action in actions
        )

    def is_ssm_managed_instance(
        self,
        account_id: str,
        region: str,
        instance_id: str,
    ) -> bool:
        assert account_id == ACCOUNT_ID
        assert region == "us-east-1"
        assert instance_id == "i-example"
        return self.ssm_managed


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


def test_ec2_ssm_edges_require_managed_instance_inventory() -> None:
    instance = _ec2_instance()
    actions = ("ssm:SendCommand", "ssm:StartSession")
    instance._lookup = CompositeResourcePermissionLookup(
        actions,
        instance.resource_type,
    )
    assert not {
        ek.SSM_CAN_SEND_COMMAND,
        ek.SSM_CAN_START_SESSION,
    }.intersection(edge.kind for edge in instance.edges)

    instance._lookup = CompositeResourcePermissionLookup(
        actions,
        instance.resource_type,
        ssm_managed=True,
    )
    ssm_edges = [
        edge
        for edge in instance.edges
        if edge.kind in {ek.SSM_CAN_SEND_COMMAND, ek.SSM_CAN_START_SESSION}
    ]
    assert {edge.kind for edge in ssm_edges} == {
        ek.SSM_CAN_SEND_COMMAND,
        ek.SSM_CAN_START_SESSION,
    }
    assert all(edge.properties.is_traversable is True for edge in ssm_edges)


def test_ec2_resource_path_does_not_repeat_ordinary_permission_edge() -> None:
    instance = _ec2_instance()
    lookup = CompositeResourcePermissionLookup(
        ("ec2:TerminateInstances",),
        instance.resource_type,
    )
    instance._lookup = lookup

    assert [edge.kind for edge in instance.edges] == [ek.CONTAINS]
    assert lookup.resource_model_requests == [
        (
            instance.arn,
            EC2_VOLUME_SWAP_ACTIONS,
        )
    ]


def test_ec2_volume_swap_requires_complete_actions_and_ebs_root() -> None:
    actions = (
        "ec2:AttachVolume",
        "ec2:DetachVolume",
        "ec2:StartInstances",
        "ec2:StopInstances",
    )
    instance = _ec2_instance()
    instance._lookup = CompositeResourcePermissionLookup(
        actions[:-1],
        instance.resource_type,
    )
    incomplete_kinds = {edge.kind for edge in instance.edges}
    assert {
        ek.CAN_ATTACH_VOLUME,
        ek.CAN_DETACH_VOLUME,
        ek.CAN_START_INSTANCE,
    }.issubset(incomplete_kinds)
    assert ek.CAN_STOP_INSTANCE not in incomplete_kinds
    assert ek.EC2_CAN_VOLUME_SWAP not in incomplete_kinds

    instance._lookup = CompositeResourcePermissionLookup(
        actions,
        instance.resource_type,
    )
    volume_swap = next(
        edge for edge in instance.edges if edge.kind == ek.EC2_CAN_VOLUME_SWAP
    )
    assert {
        ek.CAN_ATTACH_VOLUME,
        ek.CAN_DETACH_VOLUME,
        ek.CAN_START_INSTANCE,
        ek.CAN_STOP_INSTANCE,
    }.issubset(edge.kind for edge in instance.edges)
    assert volume_swap.start.value == PRINCIPAL_ARN
    assert volume_swap.end.value == instance.arn
    assert volume_swap.properties.composed is True
    assert (
        list(
            EC2Instance.identity_final_permission_edges(
                tuple(
                    finalized_permission_row(instance, action)
                    for action in actions
                )
            )
        )
        == []
    )

    instance = _ec2_instance(ebs_root=False)
    instance._lookup = CompositeResourcePermissionLookup(
        actions,
        instance.resource_type,
    )
    non_ebs_kinds = {edge.kind for edge in instance.edges}
    assert {
        ek.CAN_ATTACH_VOLUME,
        ek.CAN_DETACH_VOLUME,
        ek.CAN_START_INSTANCE,
        ek.CAN_STOP_INSTANCE,
    }.issubset(non_ebs_kinds)
    assert ek.EC2_CAN_VOLUME_SWAP not in non_ebs_kinds
