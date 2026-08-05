import json

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.models.account import Account
from openhound_aws.models.cloudformation import (
    CloudFormationStack,
    CloudFormationStackSet,
)
from openhound_aws.models.ec2_instance import EC2Instance
from openhound_aws.models.eks import EKSCluster, EKSNodeGroup
from openhound_aws.models.gaad import AADPolicy, AADRole, AADUser
from openhound_aws.models.group import Group
from openhound_aws.models.kms import KMSKey
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.models.oidc_provider import OIDCProvider
from openhound_aws.models.organizations import Organization
from openhound_aws.models.org_policy import ServiceControlPolicy
from openhound_aws.models.policy import Policy
from openhound_aws.models.role import Role
from openhound_aws.models.s3_bucket import S3Bucket
from openhound_aws.models.s3_objects import S3Object
from openhound_aws.models.saml_provider import SAMLProvider
from openhound_aws.models.ssm import SSMParameter
from openhound_aws.models.user import User
from openhound_aws.permissions.evidence import ConditionEvidence


ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"


class PropertyLookup:
    def collection_environment_account(self) -> str:
        return ACCOUNT_ID

    def account_organization(
        self, account_id: str
    ) -> tuple[str | None, str | None, str | None]:
        assert account_id == ACCOUNT_ID
        return "o-example", "o-example/r-root/ou-apps/", "111111111111"

    def permission_boundary(self, principal_arn: str) -> str | None:
        return f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"

    def external_role_trust_accounts(self, account_id: str) -> list[str]:
        assert account_id == ACCOUNT_ID
        return [OTHER_ACCOUNT_ID]

    def iter_final_permissions_for_account(
        self,
        account_id: str,
        *,
        direct_resource_types: tuple[str, ...],
    ):
        assert account_id == ACCOUNT_ID
        assert direct_resource_types
        return iter(())

    def iter_principal_evaluation_permissions_for_account(
        self,
        account_id: str,
    ):
        assert account_id == ACCOUNT_ID
        return iter(())

    def iter_eks_composition_permissions_for_account(
        self,
        account_id: str,
    ):
        assert account_id == ACCOUNT_ID
        return iter(())

    def role_trusted_services(
        self,
        account_id: str,
    ) -> tuple[tuple[str, str], ...]:
        assert account_id == ACCOUNT_ID
        return ()

    def iter_role_resource_model_permissions_for_account(
        self,
        account_id: str,
    ):
        assert account_id == ACCOUNT_ID
        return iter(())


def test_iam_gaad_models_retain_node_metadata() -> None:
    user = AADUser.model_validate(
        {
            "UserName": "alice",
            "UserId": "AIDAALICE",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
            "Path": "/",
            "CreateDate": "2024-01-01T00:00:00Z",
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    role = AADRole.model_validate(
        {
            "RoleName": "app",
            "RoleId": "AROAAPP",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/app",
            "Path": "/",
            "CreateDate": "2024-01-01T00:00:00Z",
            "MaxSessionDuration": 7200,
            "RoleLastUsed": {
                "LastUsedDate": "2024-02-01T00:00:00Z",
                "Region": "eu-west-1",
            },
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    policy = AADPolicy.model_validate(
        {
            "PolicyName": "ReadOnly",
            "PolicyId": "ANPAREADONLY",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/ReadOnly",
            "Path": "/",
            "DefaultVersionId": "v1",
            "AttachmentCount": 1,
            "IsAttachable": True,
            "CreateDate": "2024-01-01T00:00:00Z",
        }
    )

    assert user.tags is not None
    assert user.tags[0].key == "env"
    assert user.tags[0].value == "prod"
    assert user.model_dump(by_alias=True)["Tags"] == [{"Key": "env", "Value": "prod"}]
    assert role.max_session_duration == 7200
    assert role.role_last_used is not None
    assert role.role_last_used.region == "eu-west-1"
    assert role.tags is not None
    assert role.tags[0].key == "env"
    assert role.tags[0].value == "prod"
    assert policy.is_attachable is True


def test_iam_nodes_emit_flattened_and_serialized_properties() -> None:
    user = User.model_validate(
        {
            "UserName": "alice",
            "UserId": "AIDAALICE",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
            "Path": "/",
            "CreateDate": "2024-01-01T00:00:00Z",
            "PasswordLastUsed": "2024-02-01T00:00:00Z",
            "AccountId": ACCOUNT_ID,
            "GroupList": [],
            "Tags": [
                {"Key": "team", "Value": "security"},
                {"Key": "env", "Value": "prod"},
            ],
        }
    )
    role = Role.model_validate(
        {
            "RoleName": "app",
            "RoleId": "AROAAPP",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/app",
            "Path": "/",
            "CreateDate": "2024-01-01T00:00:00Z",
            "AccountId": ACCOUNT_ID,
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "sts:AssumeRole",
                },
            },
            "MaxSessionDuration": 7200,
            "RoleLastUsed": {
                "LastUsedDate": "2024-02-01T00:00:00Z",
                "Region": "eu-west-1",
            },
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    user._lookup = PropertyLookup()
    role._lookup = PropertyLookup()
    policy = Policy.model_validate(
        {
            "PolicyName": "ReadOnly",
            "PolicyId": "ANPAREADONLY",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/ReadOnly",
            "Path": "/",
            "DefaultVersionId": "v1",
            "AttachmentCount": 1,
            "IsAttachable": True,
            "CreateDate": "2024-01-01T00:00:00Z",
            "UpdateDate": "2024-02-01T00:00:00Z",
            "AccountId": ACCOUNT_ID,
            "IsAWSManaged": False,
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": {"Effect": "Allow", "Action": "s3:GetObject"},
            },
        }
    )
    aws_policy = policy.model_copy(
        update={
            "account_id": "aws",
            "arn": "arn:aws:iam::aws:policy/ReadOnly",
            "is_aws_managed": True,
        }
    )
    aws_policy._lookup = PropertyLookup()

    assert set(user.tags_flat or []) == {"env=prod", "team=security"}
    assert user.as_node.properties.tags == user.tags_flat
    assert user.as_node.properties.password_last_used == "2024-02-01T00:00:00+00:00"
    assert user.as_node.properties.permissions_boundary_arn == (
        f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"
    )

    role_properties = role.as_node.properties
    assert role.tags_flat == ["env=prod"]
    assert role_properties.max_session_duration == 7200
    assert role_properties.last_used_date == "2024-02-01T00:00:00+00:00"
    assert role_properties.last_used_region == "eu-west-1"
    assert role_properties.tags == ["env=prod"]
    assert role_properties.permissions_boundary_arn == (
        f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"
    )
    assert (
        json.loads(role_properties.assume_role_policy_document or "{}")["Statement"][
            "Action"
        ]
        == "sts:AssumeRole"
    )

    policy_properties = policy.as_node.properties
    assert user.as_node.properties.name == f"{ACCOUNT_ID}:alice"
    assert user.as_node.properties.displayname == "alice"
    assert user.as_node.properties.account_id == ACCOUNT_ID
    assert user.as_node.properties.region == "global"
    assert user.as_node.properties.user_name == "alice"
    assert role_properties.name == f"{ACCOUNT_ID}:app"
    assert role_properties.displayname == "app"
    assert role_properties.role_name == "app"
    assert policy_properties.name == f"{ACCOUNT_ID}:ReadOnly"
    assert policy_properties.displayname == "ReadOnly"
    assert policy_properties.policy_name == "ReadOnly"
    assert policy_properties.policy_id == "ANPAREADONLY"
    assert policy_properties.path == "/"
    assert policy_properties.default_version_id == "v1"
    assert policy_properties.is_attachable is True
    assert policy_properties.update_date == "2024-02-01T00:00:00+00:00"
    assert aws_policy.as_node.properties.name == "aws:ReadOnly"
    assert (
        json.loads(policy_properties.policy_document or "{}")["Statement"]["Action"]
        == "s3:GetObject"
    )


def test_account_node_emits_organization_context() -> None:
    account = Account.model_validate({"AccountId": ACCOUNT_ID})
    account._lookup = PropertyLookup()

    node = account.as_node

    assert node.id == account_node_id(ACCOUNT_ID)
    assert node.properties.environmentid == node.id
    assert node.properties.arn == f"arn:aws:iam::{ACCOUNT_ID}:root"
    assert node.properties.account_id == ACCOUNT_ID
    assert node.properties.region == "global"
    assert node.properties.org_id == "o-example"
    assert node.properties.org_path == "o-example/r-root/ou-apps/"
    assert node.properties.management_account_id == "111111111111"


def test_account_emits_aggregated_external_role_trust_edges() -> None:
    account = Account.model_validate({"AccountId": ACCOUNT_ID})
    account._lookup = PropertyLookup()

    edges = list(account.edges)

    assert [edge.kind for edge in edges] == [ek.HAS_EXTERNAL_ROLE_TRUST]
    assert edges[0].start.value == account.as_node.id
    assert edges[0].end.value == account_node_id(OTHER_ACCOUNT_ID)


def test_account_emits_final_permission_edges() -> None:
    class PermissionLookup(PropertyLookup):
        def iter_final_permissions_for_account(
            self,
            account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            assert account_id == ACCOUNT_ID
            assert direct_resource_types
            account_arn = account_node_id(account_id)
            return iter(
                (
                    (
                        f"arn:aws:iam::{ACCOUNT_ID}:role/app",
                        ACCOUNT_ID,
                        "lambda:CreateFunction",
                        account_arn,
                        ACCOUNT_ID,
                        "aws:account",
                        False,
                        "",
                    ),
                    (
                        f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
                        ACCOUNT_ID,
                        "iam:CreateUser",
                        account_arn,
                        ACCOUNT_ID,
                        "aws:account",
                        True,
                        "",
                    ),
                    (
                        f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
                        ACCOUNT_ID,
                        "kms:ListKeys",
                        account_arn,
                        ACCOUNT_ID,
                        "aws:account",
                        False,
                        '[{"source":"identity"}]',
                    ),
                ),
            )

    account = Account.model_validate({"AccountId": ACCOUNT_ID})
    account._lookup = PermissionLookup()

    edges = list(account.edges)

    permission_edges = [
        edge for edge in edges if edge.kind != ek.HAS_EXTERNAL_ROLE_TRUST
    ]
    assert {edge.kind for edge in permission_edges} == {
        ek.CAN_LIST_KMS_KEYS,
        ek.CAN_CREATE_LAMBDA_FUNCTION,
        ek.CAN_CREATE_USER,
    }
    assert all(
        edge.end.value == account_node_id(ACCOUNT_ID) for edge in permission_edges
    )
    kms_edge = next(
        edge for edge in permission_edges if edge.kind == ek.CAN_LIST_KMS_KEYS
    )
    assert kms_edge.properties.has_conditions is True
    assert ConditionEvidence.from_json(kms_edge.properties.conditions)


def test_iam_group_and_organization_emit_compatible_names() -> None:
    group = Group.model_validate(
        {
            "GroupName": "admins",
            "GroupId": "AGPAADMINS",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:group/admins",
            "Path": "/",
            "CreateDate": "2024-01-01T00:00:00Z",
            "AccountId": ACCOUNT_ID,
        }
    )
    organization = Organization.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Organization": {
                "Id": "o-example",
                "Arn": f"arn:aws:organizations::{ACCOUNT_ID}:organization/o-example",
                "FeatureSet": "ALL",
                "ManagementAccountId": ACCOUNT_ID,
            },
        }
    )

    assert group.as_node.properties.name == f"{ACCOUNT_ID}:admins"
    assert group.as_node.properties.displayname == "admins"
    assert group.as_node.properties.group_name == "admins"
    assert group.as_node.properties.create_date == "2024-01-01T00:00:00+00:00"
    assert organization.as_node.properties.org_id == "o-example"
    assert organization.as_node.properties.master_account_id == ACCOUNT_ID


def test_policy_and_s3_nodes_emit_json_documents() -> None:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "*",
    }
    scp = ServiceControlPolicy.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Id": "p-example",
            "Arn": "arn:aws:organizations::aws:policy/service_control_policy/p-example",
            "Name": "Example",
            "Content": {"Version": "2012-10-17", "Statement": [statement]},
            "AwsManaged": False,
            "Type": "SERVICE_CONTROL_POLICY",
        }
    )
    bucket = S3Bucket.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Arn": "arn:aws:s3:::example",
            "Region": "eu-west-1",
            "Bucket": {
                "Name": "example",
                "CreationDate": "2024-01-01T00:00:00Z",
            },
            "Policy": {"Version": "2012-10-17", "Statement": [statement]},
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    obj = S3Object.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "BucketName": "example",
            "BucketArn": "arn:aws:s3:::example",
            "Object": {
                "Key": "document.txt",
                "LastModified": "2024-02-01T00:00:00Z",
            },
        }
    )

    assert json.loads(scp.as_node.properties.content or "{}") == {
        "Statement": [statement],
        "Version": "2012-10-17",
    }
    assert json.loads(bucket.as_node.properties.bucket_policy or "{}")["Statement"] == [
        statement
    ]
    assert bucket.as_node.properties.tags == ["env=prod"]
    assert bucket.as_node.properties.creation_date == "2024-01-01T00:00:00+00:00"
    assert bucket.as_node.properties.name == f"{ACCOUNT_ID}:example"
    assert bucket.as_node.properties.displayname == "example"
    assert obj.as_node.properties.name == f"{ACCOUNT_ID}:example/document.txt"
    assert obj.as_node.properties.displayname == "document.txt"
    assert obj.as_node.properties.bucket_arn == "arn:aws:s3:::example"
    assert obj.as_node.properties.last_modified == "2024-02-01T00:00:00+00:00"


def test_compute_nodes_emit_primitive_properties() -> None:
    stack = CloudFormationStack.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "Stack": {
                "StackId": f"arn:aws:cloudformation:eu-west-1:{ACCOUNT_ID}:stack/app/id",
                "StackName": "app",
                "Tags": [
                    {"Key": "team", "Value": "security"},
                    {"Key": "env", "Value": "prod"},
                ],
            },
        }
    )
    stack_set = CloudFormationStackSet.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "StackSet": {
                "StackSetName": "application",
                "StackSetARN": (
                    f"arn:aws:cloudformation:eu-west-1:{ACCOUNT_ID}:"
                    "stackset/application:12345678"
                ),
            },
        }
    )
    instance = EC2Instance.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "Arn": f"arn:aws:ec2:eu-west-1:{ACCOUNT_ID}:instance/i-123",
            "Instance": {
                "InstanceId": "i-123",
                "LaunchTime": "2024-01-01T00:00:00Z",
                "PublicIpAddress": "203.0.113.10",
                "Tags": [{"Key": "env", "Value": "prod"}],
                "SecurityGroups": [{"GroupId": "sg-123", "GroupName": "app"}],
            },
        }
    )
    cluster = EKSCluster.model_validate(
        {
            "name": "prod",
            "arn": f"arn:aws:eks:eu-west-1:{ACCOUNT_ID}:cluster/prod",
            "accountId": ACCOUNT_ID,
            "region": "eu-west-1",
            "platformVersion": "eks.12",
            "identity": {"oidc": {"issuer": "https://issuer.example"}},
            "tags": {"team": "security", "env": "prod"},
        }
    )
    node_group = EKSNodeGroup.model_validate(
        {
            "nodegroupName": "workers",
            "nodegroupArn": f"arn:aws:eks:eu-west-1:{ACCOUNT_ID}:nodegroup/prod/workers/id",
            "accountId": ACCOUNT_ID,
            "region": "eu-west-1",
            "tags": {"team": "security", "env": "prod"},
        }
    )

    assert set(stack.tags_flat or []) == {"env=prod", "team=security"}
    assert stack.as_node.properties.name == f"{ACCOUNT_ID}:app"
    assert stack.as_node.properties.displayname == "app"
    assert stack.as_node.properties.tags == stack.tags_flat
    assert stack_set.as_node.properties.name == f"{ACCOUNT_ID}:application"
    assert stack_set.as_node.properties.displayname == "application"
    assert instance.as_node.properties.name == f"{ACCOUNT_ID}:i-123"
    assert instance.as_node.properties.displayname == "i-123"
    assert instance.as_node.properties.public_ip == "203.0.113.10"
    assert instance.as_node.properties.launch_time == "2024-01-01T00:00:00+00:00"
    assert instance.as_node.properties.tags == ["env=prod"]
    assert json.loads(instance.as_node.properties.security_groups or "[]") == [
        {"GroupId": "sg-123", "GroupName": "app"}
    ]
    assert cluster.as_node.properties.platform_version == "eks.12"
    assert cluster.as_node.properties.name == f"{ACCOUNT_ID}:prod"
    assert cluster.as_node.properties.displayname == "prod"
    assert cluster.as_node.properties.oidc_issuer == "https://issuer.example"
    assert set(cluster.tags_flat or []) == {"env=prod", "team=security"}
    assert cluster.as_node.properties.tags == cluster.tags_flat
    assert set(node_group.tags_flat or []) == {"env=prod", "team=security"}
    assert node_group.as_node.properties.name == f"{ACCOUNT_ID}:workers"
    assert node_group.as_node.properties.displayname == "workers"
    assert node_group.as_node.properties.tags == node_group.tags_flat


def test_kms_and_lambda_nodes_emit_json_properties() -> None:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "kms:Decrypt",
        "Resource": "*",
    }
    key = KMSKey.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "Arn": f"arn:aws:kms:eu-west-1:{ACCOUNT_ID}:key/key-id",
            "KeyMetadata": {
                "KeyId": "key-id",
                "Arn": f"arn:aws:kms:eu-west-1:{ACCOUNT_ID}:key/key-id",
                "CreationDate": "2024-01-01T00:00:00Z",
                "MultiRegion": True,
            },
            "Aliases": [{"AliasName": "alias/app", "TargetKeyId": "key-id"}],
            "Policy": {"Version": "2012-10-17", "Statement": [statement]},
            "Tags": [{"TagKey": "env", "TagValue": "prod"}],
        }
    )
    function = LambdaFunction.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "FunctionArn": f"arn:aws:lambda:eu-west-1:{ACCOUNT_ID}:function:app",
            "Function": {
                "FunctionName": "app",
                "FunctionArn": f"arn:aws:lambda:eu-west-1:{ACCOUNT_ID}:function:app",
                "Layers": [{"Arn": "arn:aws:lambda:eu-west-1:aws:layer:example:1"}],
            },
            "Policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "lambda:InvokeFunction",
                        "Resource": "*",
                    }
                ],
            },
            "Tags": {"env": "prod", "team": "security"},
        }
    )

    assert key.as_node.properties.name == f"{ACCOUNT_ID}:alias/app"
    assert key.as_node.properties.displayname == "alias/app"
    assert key.as_node.properties.multi_region is True
    assert key.as_node.properties.creation_date == "2024-01-01T00:00:00+00:00"
    assert json.loads(key.as_node.properties.aliases or "[]") == [
        {"AliasName": "alias/app", "TargetKeyId": "key-id"}
    ]
    assert json.loads(key.as_node.properties.key_policy or "{}")["Statement"] == [
        statement
    ]
    assert key.as_node.properties.tags == ["env=prod"]
    assert function.as_node.properties.name == f"{ACCOUNT_ID}:app"
    assert function.as_node.properties.displayname == "app"
    assert json.loads(function.as_node.properties.layers or "[]") == [
        {"Arn": "arn:aws:lambda:eu-west-1:aws:layer:example:1"}
    ]
    assert (
        json.loads(function.as_node.properties.resource_policy or "{}")["Statement"][0][
            "Action"
        ]
        == "lambda:InvokeFunction"
    )
    assert set(function.as_node.properties.tags or []) == {
        "env=prod",
        "team=security",
    }


def test_ssm_parameter_node_emits_flattened_tags() -> None:
    parameter = SSMParameter.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "eu-west-1",
            "Parameter": {
                "Name": "/app/config",
                "ARN": f"arn:aws:ssm:eu-west-1:{ACCOUNT_ID}:parameter/app/config",
                "Type": "SecureString",
                "LastModifiedDate": "2024-01-01T00:00:00Z",
            },
            "Tags": [
                {"Key": "env", "Value": "prod"},
                {"Key": "team", "Value": "security"},
            ],
        }
    )

    assert parameter.as_node.properties.name == f"{ACCOUNT_ID}:/app/config"
    assert parameter.as_node.properties.displayname == "/app/config"
    assert parameter.as_node.properties.tags == [
        "env=prod",
        "team=security",
    ]
    assert parameter.as_node.properties.type == "SecureString"
    assert parameter.as_node.properties.last_modified == ("2024-01-01T00:00:00+00:00")


def test_identity_provider_nodes_emit_flattened_tags() -> None:
    saml_provider = SAMLProvider.model_validate(
        {
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/example",
            "AccountId": ACCOUNT_ID,
            "Tags": [{"Key": "env", "Value": "prod"}],
        }
    )
    oidc_provider = OIDCProvider.model_validate(
        {
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/issuer.example",
            "AccountId": ACCOUNT_ID,
            "Tags": [{"Key": "team", "Value": "security"}],
        }
    )

    assert saml_provider.as_node.properties.name == f"{ACCOUNT_ID}:example"
    assert saml_provider.as_node.properties.displayname == "example"
    assert saml_provider.as_node.properties.tags == ["env=prod"]
    assert oidc_provider.as_node.properties.name == f"{ACCOUNT_ID}:issuer.example"
    assert oidc_provider.as_node.properties.displayname == "issuer.example"
    assert oidc_provider.as_node.properties.tags == ["team=security"]
