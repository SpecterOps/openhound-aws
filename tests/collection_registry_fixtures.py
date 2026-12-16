"""Synthetic transport and upstream fixtures for every collection registration.

No AWS connection is created. Unknown operations fail instead of silently
returning an empty response. Labels distinguish earlier, failed and later work.
"""

from copy import deepcopy
from types import SimpleNamespace

from saml_fixtures import metadata

from openhound_aws import models
from openhound_aws.auth import BucketPolicyConfiguration
from openhound_aws.collection_errors import CollectionFailures

ACCOUNTS = ("111111111111", "222222222222")
REGIONS = ("us-east-1", "eu-west-1")
LABELS = ("before", "broken", "after")
DATE = "2026-01-01T00:00:00Z"
SAML_METADATA = metadata()

# SAML trust candidates are local projections of the collected roles.
SAML_CANDIDATE_RESOURCES = (
    "saml_issuers",
    "saml_assertion_consumer_services",
    "saml_account_resolution_rules",
    "saml_account_resolution_fields",
)

# This is deliberately explicit. Registry discovery must reject missing fixtures.
FIXTURES = {
    "accounts",
    "regions",
    "resources",
    "resource_identity",
    "cloudformation_stacks",
    "cloudformation_stack_resources",
    "cloudformation_stack_sets",
    "ec2_instances",
    "eks",
    "eks_cluster_access_entries",
    "eks_node_groups",
    "eks_pod_identity_associations",
    "gaad",
    "users",
    "groups",
    "roles",
    "policies",
    "inline_policies",
    "permission_boundaries",
    "policy_attachments",
    "saml_providers",
    "saml_service_providers",
    *SAML_CANDIDATE_RESOURCES,
    "oidc_providers",
    "kms_keys",
    "kms_resource_policies",
    "lambda_functions",
    "lambda_resource_policies",
    "organizations",
    "organization_relationships",
    "service_control_policies",
    "resource_control_policies",
    "s3_buckets",
    "s3_objects",
    "s3_account_public_access_blocks",
    "s3_resource_policies",
    "ssm_parameters",
    "ssm_managed_instances",
}


class Auth(dict):
    def __init__(self, context, failures):
        super().__init__({context.account_id: context})
        self.failures = failures
        self.contexts = [context]
        self.organization_ctx = context
        self.management_ctx = context


def iam_record(account, label, kind):
    title = kind.title()
    return {
        f"{title}Name": label,
        f"{title}Id": label,
        "Name": label,
        "Arn": f"arn:aws:iam::{account}:{kind}/{label}",
        "Path": "/",
        "CreateDate": DATE,
        "DefaultVersionId": "v1",
        "PolicyDocument": None if kind == "policy" else {"Statement": []},
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": True, "Document": {"Statement": []}}
        ],
        "PermissionsBoundary": {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": f"arn:aws:iam::{account}:policy/{label}",
        },
        "AttachedManagedPolicies": [
            {"PolicyArn": f"arn:aws:iam::{account}:policy/{label}", "PolicyName": label}
        ],
        f"{title}PolicyList": [
            {"PolicyName": label, "PolicyDocument": {"Statement": []}}
        ],
    }


def gaad_page(account):
    return {
        "AccountId": account,
        **{
            field: [iam_record(account, label, kind) for label in LABELS]
            for field, kind in (
                ("UserDetailList", "user"),
                ("GroupDetailList", "group"),
                ("RoleDetailList", "role"),
                ("Policies", "policy"),
            )
        },
    }


class BrokenRecord(dict):
    """Known identity remains present; processing the provider item fails."""

    def get(self, key, *args):
        raise RuntimeError("synthetic-secret-item")

    def __getitem__(self, key):
        raise RuntimeError("synthetic-secret-item")

    def keys(self):
        raise RuntimeError("synthetic-secret-item")

    def __iter__(self):
        raise RuntimeError("synthetic-secret-item")


class BrokenModel:
    def __init__(self, original):
        self.original = original

    def __getattr__(self, name):
        if name in {
            "arn",
            "name",
            "account_id",
            "region",
            "region_name",
            "policy_arn",
            "policy_name",
        }:
            return getattr(self.original, name)
        raise RuntimeError("synthetic-secret-local-item")


def fixture(
    name,
    account,
    region,
    fault=None,
    failures=None,
    item_fault=False,
    page_fault=None,
    response_fault=None,
    cleanup_lookup_fault=None,
):
    """Return arguments, transport events and the real column model for a site."""
    events = []
    failures = failures if failures is not None else CollectionFailures()

    def arn(service, kind, label):
        return f"arn:aws:{service}:{region}:{account}:{kind}/{label}"

    org = {
        "Id": "o-fixture",
        "Arn": f"arn:aws:organizations::{account}:organization/o-fixture",
    }
    stack = {"StackName": "parent", "StackId": arn("cloudformation", "stack", "parent")}
    cluster = {
        "name": "parent",
        "arn": arn("eks", "cluster", "parent"),
        "region": region,
        "accountId": account,
    }
    bucket = {
        "AccountId": account,
        "Region": region,
        "Arn": "arn:aws:s3:::parent",
        "Bucket": {"Name": "parent"},
    }
    policy = {"Statement": []}
    page_data = {
        "describe_instances": [
            {
                "Reservations": [
                    {"Instances": [{"InstanceId": label} for label in LABELS]}
                ]
            }
        ],
        "describe_parameters": [
            {"Parameters": [{"Name": label, "Type": "String"} for label in LABELS]}
        ],
        "describe_instance_information": [
            {"InstanceInformationList": [{"InstanceId": label} for label in LABELS]}
        ],
        "describe_stacks": [
            {
                "Stacks": [
                    {
                        "StackName": label,
                        "StackId": arn("cloudformation", "stack", label),
                    }
                    for label in LABELS
                ]
            }
        ],
        "list_stack_resources": [
            {
                "StackResourceSummaries": [
                    {
                        "LogicalResourceId": label,
                        "PhysicalResourceId": label,
                        "ResourceType": "AWS::S3::Bucket",
                    }
                    for label in LABELS
                ]
            }
        ],
        "list_stack_sets": [
            {
                "Summaries": [
                    {
                        "StackSetName": label,
                        "StackSetARN": arn("cloudformation", "stackset", label),
                    }
                    for label in LABELS
                ]
            }
        ],
        "list_clusters": [{"clusters": list(LABELS)}],
        "list_nodegroups": [{"nodegroups": list(LABELS)}],
        "get_account_authorization_details": [gaad_page(account)],
        "list_aliases": [
            {
                "Aliases": [
                    {"AliasName": f"alias/{label}", "TargetKeyId": label}
                    for label in LABELS
                ]
            }
        ],
        "list_keys": [
            {
                "Keys": [
                    {"KeyId": label, "KeyArn": arn("kms", "key", label)}
                    for label in LABELS
                ]
            }
        ],
        "list_grants": [{"Grants": [{"GrantId": "grant"}]}],
        "list_resource_tags": [{"Tags": [{"TagKey": "key", "TagValue": "value"}]}],
        "list_functions": [
            {
                "Functions": [
                    {
                        "FunctionName": label,
                        "FunctionArn": arn("lambda", "function", label),
                    }
                    for label in LABELS
                ]
            }
        ],
        "list_accounts": [
            {
                "Accounts": [
                    {
                        "Id": account,
                        "Name": "fixture",
                        "Arn": f"arn:aws:organizations::{account}:account/o-fixture/{account}",
                    }
                ]
            }
        ],
        "list_policies": [
            {
                "Policies": [
                    {
                        "Id": label,
                        "Name": label,
                        "Arn": f"arn:aws:organizations::{account}:policy/o-fixture/service_control_policy/{label}",
                        "AwsManaged": False,
                        "Type": "SERVICE_CONTROL_POLICY",
                    }
                    for label in LABELS
                ]
            }
        ],
        "list_targets_for_policy": [
            {
                "Targets": [
                    {
                        "TargetId": "target",
                        "Arn": org["Arn"],
                        "Name": "target",
                        "Type": "ORGANIZATIONAL_UNIT",
                    }
                ]
            }
        ],
        "list_objects_v2": [
            {"Contents": [{"Key": label, "Size": 1} for label in LABELS]}
        ],
        "search": [
            {
                "Resources": [
                    {
                        "Arn": arn("ec2", "instance", label),
                        "OwningAccountId": account,
                        "Region": region,
                        "ResourceType": "ec2:instance",
                        "Service": "ec2",
                        "Properties": [],
                    }
                    for label in LABELS
                ]
            }
        ],
    }

    item_injected = False
    page_injected = False

    def corrupt(value):
        nonlocal item_injected
        if isinstance(value, list):
            return [corrupt(v) for v in value]
        if isinstance(value, dict):
            if not item_injected and any(
                isinstance(v, str) and (v == "broken" or v.endswith("/broken"))
                for v in value.values()
            ):
                item_injected = True
                events.append(("item-fault", {}))
                if item_fault == "scalar":
                    return "synthetic-secret-provider-item"
                if name == "gaad":
                    return {**value, "CreateDate": "synthetic-secret-invalid-date"}
                if name == "cloudformation_stack_resources":
                    # This transformer forwards the item without reading it;
                    # inject at its actual validation site instead.
                    return {**value, "LogicalResourceId": object()}
                return BrokenRecord(value)
            return {k: corrupt(v) for k, v in value.items()}
        return value

    def request(operation, **kwargs):
        events.append((operation, deepcopy(kwargs)))
        if fault is not None:
            fault(operation, kwargs)
        if operation == "describe_regions":
            return {"Regions": [{"RegionName": label} for label in LABELS]}
        if operation == "describe_stack_set":
            label = kwargs["StackSetName"]
            return {
                "StackSet": {
                    "StackSetName": label,
                    "StackSetARN": arn("cloudformation", "stackset", label),
                }
            }
        if operation == "describe_cluster":
            label = kwargs["name"]
            return {
                "cluster": {
                    **cluster,
                    "name": label,
                    "arn": arn("eks", "cluster", label),
                }
            }
        if operation == "list_access_entries":
            return {
                "accessEntries": [
                    f"arn:aws:iam::{account}:role/{label}" for label in LABELS
                ]
            }
        if operation == "describe_access_entry":
            return {"accessEntry": {"principalArn": kwargs["principalArn"]}}
        if operation == "list_associated_access_policies":
            return {"associatedAccessPolicies": []}
        if operation == "describe_nodegroup":
            return {"nodegroup": {"nodegroupName": kwargs["nodegroupName"]}}
        if operation == "list_pod_identity_associations":
            return {
                "associations": [
                    {
                        "associationId": label,
                        "associationArn": arn("eks", "podidentityassociation", label),
                    }
                    for label in LABELS
                ]
            }
        if operation == "describe_pod_identity_association":
            return {"association": {"associationId": kwargs["associationId"]}}
        if operation in {"list_saml_providers", "list_open_id_connect_providers"}:
            kind = (
                "saml-provider"
                if operation == "list_saml_providers"
                else "oidc-provider"
            )
            key = (
                "SAMLProviderList"
                if kind == "saml-provider"
                else "OpenIDConnectProviderList"
            )
            return (
                corrupt(
                    {
                        key: [
                            {"Arn": f"arn:aws:iam::{account}:{kind}/{label}"}
                            for label in LABELS
                        ]
                    }
                )
                if item_fault
                else {
                    key: [
                        {"Arn": f"arn:aws:iam::{account}:{kind}/{label}"}
                        for label in LABELS
                    ]
                }
            )
        if operation == "get_saml_provider":
            return {"SAMLMetadataDocument": SAML_METADATA}
        if operation in {
            "get_open_id_connect_provider",
            "get_function_url_config",
            "get_bucket_acl",
            "get_bucket_policy_status",
            "get_public_access_block",
            "get_bucket_ownership_controls",
        }:
            return {}
        if operation == "describe_key":
            label = kwargs["KeyId"]
            return {"KeyMetadata": {"KeyId": label, "Arn": arn("kms", "key", label)}}
        if operation in {"get_key_policy", "get_policy", "get_bucket_policy"}:
            return {"Policy": '{"Statement": []}'}
        if operation == "get_key_rotation_status":
            return {"KeyRotationEnabled": True}
        if operation == "list_tags":
            return {"Tags": {}}
        if operation == "list_tags_for_resource":
            return {"TagList": []}
        if operation == "describe_organization":
            return {"Organization": org}
        if operation == "list_roots":
            return {"Roots": [{"Id": "r-fixture"}]}
        if operation == "describe_policy":
            return {"Policy": {"Content": '{"Statement": []}'}}
        if operation == "list_buckets":
            return (
                corrupt({"Buckets": [{"Name": label} for label in LABELS]})
                if item_fault
                else {"Buckets": [{"Name": label} for label in LABELS]}
            )
        if operation == "get_bucket_location":
            return {"LocationConstraint": region}
        if operation == "get_bucket_tagging":
            return {"TagSet": []}
        if operation == "list_views":
            return {"Views": [arn("resource-explorer-2", "view", "fixture")]}
        raise AssertionError(f"Missing synthetic operation: {operation}")

    client_count = 0

    class Client:
        def __init__(self, owned):
            self.owned = owned
            self.identity = None

        def __getattr__(self, operation):
            def call(**kwargs):
                if self.owned and self.identity is None:
                    self.identity = next(
                        (
                            str(kwargs[k])
                            for k in (
                                "name",
                                "principalArn",
                                "nodegroupName",
                                "associationId",
                                "Bucket",
                            )
                            if k in kwargs
                        ),
                        None,
                    )
                response = request(operation, **kwargs)
                return (
                    response_fault(operation, kwargs, response)
                    if response_fault is not None
                    else response
                )

            return call

        def get_paginator(self, operation):
            events.append(("setup:" + operation, {}))
            if fault is not None:
                fault("setup:" + operation, {})

            def pages(**kwargs):
                nonlocal page_injected
                events.append(("page:" + operation, deepcopy(kwargs)))
                # Two independent pages give the generic probe prior output to retain.
                if operation == "list_children":
                    data = (
                        [
                            {
                                "Children": [
                                    {"Id": label, "Type": "ACCOUNT"} for label in LABELS
                                ]
                            }
                        ]
                        if kwargs["ChildType"] == "ACCOUNT"
                        else [{"Children": []}]
                    )
                else:
                    data = (
                        corrupt(deepcopy(page_data[operation]))
                        if item_fault
                        else deepcopy(page_data[operation])
                    )
                yield from data
                if (
                    page_fault == operation
                    and not page_injected
                    and any(
                        any(isinstance(v, list) and v for v in page.values())
                        for page in data
                    )
                ):
                    page_injected = True
                    events.append(("page-item-fault", {}))
                    yield BrokenRecord()
                    yield from deepcopy(data)
                if fault is not None:
                    fault("page:" + operation, kwargs)

            return SimpleNamespace(paginate=pages)

        @property
        def close(self):
            if cleanup_lookup_fault is not None:
                cleanup_lookup_fault(self.identity)
            return self._close

        def _close(self):
            identity = {"resource": self.identity} if self.identity else {}
            events.append(("close", identity))
            if fault is not None:
                fault("close", identity)

    def create_client(service, **kwargs):
        nonlocal client_count
        client_count += 1
        events.append(("client", {"service": service, **kwargs}))
        if fault is not None:
            fault("client", {"service": service, **kwargs})
        owned = client_count > 1 and name in {
            "eks",
            "eks_cluster_access_entries",
            "eks_node_groups",
            "eks_pod_identity_associations",
            "s3_buckets",
        }
        return Client(owned)

    context = SimpleNamespace(
        account_id=account,
        endpoint_url=None,
        session=SimpleNamespace(region_name=region, client=create_client),
    )
    auth = Auth(context, failures)
    args = {"auth": auth}
    upstream = models.Account(AccountId=account)
    if name in {
        "ec2_instances",
        "ssm_parameters",
        "ssm_managed_instances",
        "cloudformation_stacks",
        "cloudformation_stack_sets",
        "kms_keys",
        "lambda_functions",
    }:
        upstream = models.AWSRegion(AccountId=account, RegionName=region)
    elif name == "cloudformation_stack_resources":
        upstream = models.CloudFormationStack(
            AccountId=account, Region=region, Stack=stack
        )
    elif name.startswith("eks_"):
        upstream = models.EKSCluster(**cluster)
    elif name in {
        "users",
        "groups",
        "roles",
        "policies",
        "inline_policies",
        "permission_boundaries",
        "policy_attachments",
    }:
        upstream = models.AccountAuthorizationDetails(**gaad_page(account))
    elif name == "organization_relationships":
        upstream = models.Organization(
            AccountId=account, Organization=org, Roots=[{"Id": "r-fixture"}]
        )
    elif name == "s3_objects":
        upstream = models.S3Bucket(**bucket)
    elif name == "kms_resource_policies":
        upstream = models.KMSKey(
            AccountId=account,
            Region=region,
            Arn=arn("kms", "key", "parent"),
            KeyMetadata={"KeyId": "parent", "Arn": arn("kms", "key", "parent")},
            Policy=policy,
        )
        args = {}
    elif name == "lambda_resource_policies":
        upstream = models.LambdaFunction(
            FunctionArn=arn("lambda", "function", "parent"),
            AccountId=account,
            Region=region,
            Function={
                "FunctionArn": arn("lambda", "function", "parent"),
                "FunctionName": "parent",
            },
            Policy=policy,
        )
        args = {}
    elif name == "s3_resource_policies":
        upstream = models.S3Bucket(**bucket, Policy=policy)
        args = {}
    elif name == "resource_identity":
        upstream = models.EKSCluster(**cluster)
        args = {"resource_type": "eks:cluster"}
    elif name == "saml_service_providers":
        role = f"arn:aws:iam::{account}:role/{LABELS[0]}"
        upstream = models.Role(
            Arn=role,
            AccountId=account,
            RoleName=LABELS[0],
            RoleId=LABELS[0],
            Path="/",
            AssumeRolePolicyDocument={
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "Federated": f"arn:aws:iam::{account}:saml-provider/p"
                        },
                        "Action": "sts:AssumeRoleWithSAML",
                        "Condition": {
                            "StringEquals": {
                                "saml:aud": "https://signin.aws.amazon.com/saml"
                            }
                        },
                    }
                ]
            },
        )
        args = {}
    elif name in SAML_CANDIDATE_RESOURCES:
        upstream = models.SAMLServiceProvider(
            account_id=account,
            role_arn=f"arn:aws:iam::{account}:role/{LABELS[0]}",
            provider_arn=f"arn:aws:iam::{account}:saml-provider/p",
            acs_url="https://signin.aws.amazon.com/saml",
        )
        args = {}
    if name in {"s3_buckets", "s3_objects"}:
        args["bucket_policy"] = BucketPolicyConfiguration.from_init_value(
            {
                "include": True,
                "max_objects": 100,
                "rule": [{"match_bucket": ".*", "match_object": ".*", "include": True}],
            }
        )
    if item_fault and name in {
        "users",
        "groups",
        "roles",
        "policies",
        "inline_policies",
        "permission_boundaries",
        "policy_attachments",
    }:
        field = {
            "groups": "group_detail_list",
            "roles": "role_detail_list",
            "policies": "policies",
        }.get(name, "user_detail_list")
        values = list(getattr(upstream, field))
        values[1] = BrokenModel(values[1])
        upstream = upstream.model_copy(update={field: values})
        events.append(("item-fault", {}))
    elif item_fault and name in {
        "resource_identity",
        "kms_resource_policies",
        "lambda_resource_policies",
        "s3_resource_policies",
    }:
        upstream = BrokenModel(upstream)
        events.append(("item-fault", {}))
    return upstream, args, events


def expected_model_identity(name, account, region, index):
    """Independent oracle from the synthetic records, never collector selectors."""
    label = LABELS[index]
    regional = lambda service, kind, value=label: (
        f"arn:aws:{service}:{region}:{account}:{kind}/{value}"
    )
    iam = lambda kind: f"arn:aws:iam::{account}:{kind}/{label}"
    identities = {
        "accounts": f"arn:aws:organizations::{account}:account/o-fixture/{account}",
        "regions": label,
        "gaad": account,
        "organizations": f"arn:aws:organizations::{account}:organization/o-fixture",
        "organization_relationships": label,
        "service_control_policies": f"arn:aws:organizations::{account}:policy/o-fixture/service_control_policy/{label}",
        "resource_control_policies": f"arn:aws:organizations::{account}:policy/o-fixture/service_control_policy/{label}",
        "users": iam("user"),
        "groups": iam("group"),
        "roles": iam("role"),
        "policies": iam("policy"),
        "inline_policies": iam("user") + "/" + label,
        "permission_boundaries": iam("user"),
        "policy_attachments": iam("user") + "/" + label,
        "saml_providers": iam("saml-provider"),
        "oidc_providers": iam("oidc-provider"),
        "ec2_instances": regional("ec2", "instance"),
        "resources": regional("ec2", "instance"),
        "cloudformation_stacks": regional("cloudformation", "stack"),
        "cloudformation_stack_resources": label,
        "cloudformation_stack_sets": regional("cloudformation", "stackset"),
        "eks": regional("eks", "cluster"),
        "eks_cluster_access_entries": iam("role"),
        "eks_node_groups": label,
        "eks_pod_identity_associations": regional("eks", "podidentityassociation"),
        "resource_identity": regional("eks", "cluster", "parent"),
        **dict.fromkeys(
            ("saml_service_providers", *SAML_CANDIDATE_RESOURCES),
            f"arn:aws:iam::{account}:role/{LABELS[0]}",
        ),
        "kms_keys": regional("kms", "key"),
        "kms_resource_policies": regional("kms", "key", "parent"),
        "lambda_functions": regional("lambda", "function"),
        "lambda_resource_policies": regional("lambda", "function", "parent"),
        "s3_buckets": f"arn:aws:s3:::{label}",
        "s3_objects": f"arn:aws:s3:::parent/{label}",
        "s3_resource_policies": "arn:aws:s3:::parent",
        "s3_account_public_access_blocks": account,
        "ssm_parameters": label,
        "ssm_managed_instances": label,
    }
    assert set(identities) == FIXTURES, "New fixtures require independent identities"
    return identities[name]
