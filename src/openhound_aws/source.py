from collections import defaultdict
from dataclasses import dataclass

import boto3
import dlt
from botocore.exceptions import ClientError
from dlt.common.json import json

from .main import app
from .models import (
    Account,
    AWSRegion,
    CloudFormationStack,
    CloudFormationStackResource,
    EC2Instance,
    EKSAccessEntry,
    EKSCluster,
    EKSNodeGroup,
    EKSPodIdentity,
    Gaad,
    GraphEdge,
    GraphNode,
    KMSKey,
    KMSKeyGrant,
    KMSKeyPolicy,
    KMSKeyRotationStatus,
    KMSKeyTag,
    LambdaFunction,
    Organization,
    Resource,
    S3AccountPublicAccessBlock,
    S3Bucket,
    S3BucketAcl,
    S3BucketOwnershipControls,
    S3BucketPolicy,
    S3BucketPublicAccessBlock,
    S3BucketTag,
    S3Object,
    SSMManagedInstance,
    SSMParameter,
)

_GAAD_LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    region_name: str | None
    session: boto3.session.Session  # type: ignore


def _with_account(record: dict, ctx: SourceContext) -> dict:
    record["AccountId"] = ctx.account_id
    return record


@app.resource(
    name="accounts", parallelized=True, columns=Account, primary_key="AccountId"
)
def accounts(ctx: SourceContext):
    """DLT resource, emits the current AWS account as the graph environment."""
    yield {"AccountId": ctx.account_id}


@app.resource(
    name="regions", parallelized=True, columns=AWSRegion, primary_key="RegionName"
)
def regions(ctx: SourceContext):
    """DLT resource, fetches AWS regions used to seed regional collection."""
    default_region = ctx.session.region_name or "us-east-1"
    if ctx.region_name:
        yield {"RegionName": ctx.region_name}
        return

    ec2 = ctx.session.client(
        "ec2", region_name=default_region, endpoint_url=ctx.endpoint_url
    )
    response = ec2.describe_regions(
        Filters=[
            {
                "Name": "opt-in-status",
                "Values": ["opt-in-not-required", "opted-in"],
            }
        ]
    )
    region_records = response.get("Regions", [])
    if not region_records:
        yield {"RegionName": default_region}
        return

    for region in region_records:
        yield region


@app.resource(name="gaad", parallelized=True, columns=Gaad, primary_key="AccountId")
def gaad(ctx: SourceContext):
    """DLT resource, fetches IAM GetAccountAuthorizationDetails (GAAD).

    Yields one row per account containing the complete merged GAAD
    snapshot: users, groups, roles (with inline policies, attached
    policies, permissions boundaries, tags, instance profiles, trust
    policies) and all referenced managed policies with their version
    documents. This row is the authoritative IAM input for the awshound
    policy-evaluation engine in the preprocessing step.

    Yields:
        (Gaad): One merged GAAD record for the current account.
    """
    iam = ctx.session.client("iam", endpoint_url=ctx.endpoint_url)
    paginator = iam.get_paginator("get_account_authorization_details")

    merged: dict = {key: [] for key in _GAAD_LIST_KEYS}
    for page in paginator.paginate():
        for key in _GAAD_LIST_KEYS:
            merged[key].extend(page.get(key, []))

    merged["AccountId"] = ctx.account_id
    yield merged


@app.resource(name="resources", parallelized=True, columns=Resource)
def resources(ctx: SourceContext):
    """DLT resource, fetches AWS resources via Resource Explorer 2 search.

    Yields:
        (Resource): Resource Explorer records.
    """
    re = ctx.session.client("resource-explorer-2", region_name=ctx.region_name)
    views = re.list_views()
    if views["Views"]:
        view_arn = views["Views"][0]

        paginator = re.get_paginator("search")
        for page in paginator.paginate(
            ViewArn=view_arn,
            QueryString="arn",
            MaxResults=1000,
        ):
            for resource in page.get("Resources", []):
                yield resource


@app.transformer(
    name="ec2_instances", parallelized=True, columns=EC2Instance, primary_key="Arn"
)
def ec2_instances(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches EC2 instances for a region.

    Yields:
        (EC2Instance): EC2 instance records enriched with account, region, and ARN.
    """
    region_name = region.region_name
    ec2 = ctx.session.client(
        "ec2", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate():
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                instance_id = instance.get("InstanceId")
                if not instance_id:
                    continue
                yield {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "Arn": (
                        f"arn:aws:ec2:{region_name}:{ctx.account_id}:"
                        f"instance/{instance_id}"
                    ),
                    "Instance": instance,
                }


@app.transformer(name="kms_keys", parallelized=True, columns=KMSKey, primary_key="Arn")
def kms_keys(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches KMS keys for a region.

    Yields:
        (KMSKey): KMS key records enriched with metadata and optional policy data.
    """
    region_name = region.region_name
    kms = ctx.session.client(
        "kms", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    aliases_by_key_id: dict[str, list[dict]] = {}

    try:
        alias_paginator = kms.get_paginator("list_aliases")
        for alias_page in alias_paginator.paginate():
            for alias in alias_page.get("Aliases", []):
                target_key_id = alias.get("TargetKeyId")
                if target_key_id:
                    aliases_by_key_id.setdefault(target_key_id, []).append(alias)
    except ClientError:
        aliases_by_key_id = {}

    paginator = kms.get_paginator("list_keys")
    for page in paginator.paginate():
        for key_entry in page.get("Keys", []):
            key_id = key_entry.get("KeyId")
            if not key_id:
                continue

            metadata = kms.describe_key(KeyId=key_id)["KeyMetadata"]
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "Arn": metadata["Arn"],
                "KeyMetadata": metadata,
                "Aliases": aliases_by_key_id.get(key_id, []),
            }


@app.transformer(name="kms_key_policies", columns=KMSKeyPolicy, parallelized=True)
def kms_key_policies(kms_key: KMSKey, ctx: SourceContext):
    """DLT transformer, fetches KMS key policy responses for a KMS key."""
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    try:
        key_policy = kms.get_key_policy(KeyId=key_id, PolicyName="default")
    except ClientError:
        key_policy = None
    yield {
        "AccountId": ctx.account_id,
        "Region": kms_key.region,
        "KeyArn": kms_key.arn,
        "KeyId": key_id,
        "KeyPolicy": key_policy,
    }


@app.transformer(name="kms_key_grants", columns=KMSKeyGrant, parallelized=True)
def kms_key_grants(kms_key: KMSKey, ctx: SourceContext):
    """DLT transformer, fetches KMS grants for a KMS key."""
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    paginator = kms.get_paginator("list_grants")
    for page in paginator.paginate(KeyId=key_id):
        for grant in page.get("Grants", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": kms_key.region,
                "KeyArn": kms_key.arn,
                "KeyId": key_id,
                "Grant": grant,
            }


@app.transformer(name="kms_key_tags", columns=KMSKeyTag, parallelized=True)
def kms_key_tags(kms_key: KMSKey, ctx: SourceContext):
    """DLT transformer, fetches KMS tags for a KMS key."""
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    paginator = kms.get_paginator("list_resource_tags")
    for page in paginator.paginate(KeyId=key_id):
        for tag in page.get("Tags", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": kms_key.region,
                "KeyArn": kms_key.arn,
                "KeyId": key_id,
                "Tag": tag,
            }


@app.transformer(
    name="kms_key_rotation_status",
    columns=KMSKeyRotationStatus,
    parallelized=True,
)
def kms_key_rotation_status(kms_key: KMSKey, ctx: SourceContext):
    """DLT transformer, fetches KMS key rotation status for a KMS key."""
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    try:
        key_rotation_status = kms.get_key_rotation_status(KeyId=key_id)
    except ClientError:
        key_rotation_status = None
    yield {
        "AccountId": ctx.account_id,
        "Region": kms_key.region,
        "KeyArn": kms_key.arn,
        "KeyId": key_id,
        "KeyRotationStatus": key_rotation_status,
    }


@app.transformer(
    name="lambda_functions",
    parallelized=True,
    columns=LambdaFunction,
)
def lambda_functions(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches Lambda functions for a region.

    Yields:
        (LambdaFunction): Lambda function records with optional policy and URL data.
    """
    region_name = region.region_name
    lambda_client = ctx.session.client(
        "lambda", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = lambda_client.get_paginator("list_functions")

    @dlt.defer
    def _get_function_url(function: dict):
        function_arn = function.get("FunctionArn")
        try:
            url_config = lambda_client.get_function_url_config(
                FunctionName=function_arn
            )
        except ClientError:
            url_config = None

        function_with_config = {**function, "FunctionUrlConfig": url_config}
        return function_with_config

    @dlt.defer
    def _get_policy(function: dict):
        function_arn = function.get("FunctionArn")
        try:
            policy = lambda_client.get_policy(FunctionName=function_arn)
        except ClientError:
            policy = None

        function_with_policy = {**function, "Policy": policy}
        yield _get_function_url(function_with_policy)

    for page in paginator.paginate():
        for function in page.get("Functions", []):
            function = dict(function)
            function_arn = function.get("FunctionArn")
            if not function_arn:
                continue

            yield _get_policy(
                {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "FunctionArn": function_arn,
                    "Function": function,
                }
            )


@app.transformer(name="ssm_parameters", parallelized=True, columns=SSMParameter)
def ssm_parameters(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches SSM Parameter Store metadata for a region.

    Yields:
        (SSMParameter): SSM parameter metadata records.
    """
    region_name = region.region_name
    ssm = ctx.session.client(
        "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ssm.get_paginator("describe_parameters")
    for page in paginator.paginate():
        for parameter in page.get("Parameters", []):
            if not parameter.get("Name"):
                continue
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "Parameter": parameter,
            }


@app.transformer(
    name="ssm_managed_instances",
    parallelized=True,
    columns=SSMManagedInstance,
)
def ssm_managed_instances(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches SSM managed instance metadata for a region.

    Yields:
        (SSMManagedInstance): SSM managed instance support records.
    """
    region_name = region.region_name
    ssm = ctx.session.client(
        "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ssm.get_paginator("describe_instance_information")
    for page in paginator.paginate():
        for instance in page.get("InstanceInformationList", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "InstanceInformation": instance,
            }


@app.resource(name="s3_buckets", parallelized=True, columns=S3Bucket)
def s3_buckets(ctx: SourceContext):
    """DLT resource, fetches S3 buckets and their region context."""
    s3 = ctx.session.client("s3", endpoint_url=ctx.endpoint_url)
    response = s3.list_buckets()
    for bucket in response.get("Buckets", []):
        bucket_name = bucket.get("Name")
        if not bucket_name:
            continue

        location = s3.get_bucket_location(Bucket=bucket_name)
        region_name = location.get("LocationConstraint") or "us-east-1"
        yield {
            "AccountId": ctx.account_id,
            "Arn": f"arn:aws:s3:::{bucket_name}",
            "Region": region_name,
            "Bucket": bucket,
        }


@app.transformer(name="s3_bucket_policies", parallelized=True, columns=S3BucketPolicy)
def s3_bucket_policies(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches the optional S3 bucket policy."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        policy_response = s3.get_bucket_policy(Bucket=bucket.bucket.name)
        policy_content = policy_response.get("Policy")
        yield {
            "AccountId": ctx.account_id,
            "Region": bucket.region,
            "BucketName": bucket.bucket.name,
            "BucketArn": bucket.arn,
            "Policy": json.loads(policy_content) if policy_content else None,
        }
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return
        else:
            raise e


@app.transformer(name="s3_bucket_acls", parallelized=True, columns=S3BucketAcl)
def s3_bucket_acls(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches the optional S3 bucket ACL."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    acl = s3.get_bucket_acl(Bucket=bucket.bucket.name)
    acl.pop("ResponseMetadata", None)
    yield {
        "AccountId": ctx.account_id,
        "Region": bucket.region,
        "BucketName": bucket.bucket.name,
        "BucketArn": bucket.arn,
        "Acl": acl,
    }


@app.transformer(
    name="s3_bucket_public_access_blocks",
    parallelized=True,
    columns=S3BucketPublicAccessBlock,
)
def s3_bucket_public_access_blocks(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches bucket-level public access block settings."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    response = s3.get_public_access_block(Bucket=bucket.bucket.name)
    config_content = response.get("PublicAccessBlockConfiguration")
    yield {
        "AccountId": ctx.account_id,
        "Region": bucket.region,
        "BucketName": bucket.bucket.name,
        "BucketArn": bucket.arn,
        "PublicAccessBlockConfiguration": config_content if config_content else None,
    }


@app.transformer(
    name="s3_bucket_ownership_controls",
    parallelized=True,
    columns=S3BucketOwnershipControls,
)
def s3_bucket_ownership_controls(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches S3 bucket ownership controls."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    response = s3.get_bucket_ownership_controls(Bucket=bucket.bucket.name)
    ownership_controls = response.get("OwnershipControls")
    yield {
        "AccountId": ctx.account_id,
        "Region": bucket.region,
        "BucketName": bucket.bucket.name,
        "BucketArn": bucket.arn,
        "OwnershipControls": ownership_controls if ownership_controls else None,
    }


@app.transformer(name="s3_bucket_tags", parallelized=True, columns=S3BucketTag)
def s3_bucket_tags(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches S3 bucket tags as one row per bucket."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        response = s3.get_bucket_tagging(Bucket=bucket.bucket.name)
        tag_set = response.get("TagSet", [])
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchTagSet":
            return
        raise e
    yield {
        "AccountId": ctx.account_id,
        "Region": bucket.region,
        "BucketName": bucket.bucket.name,
        "BucketArn": bucket.arn,
        "TagSet": tag_set,
    }


@app.transformer(name="s3_objects", parallelized=True, columns=S3Object)
def s3_objects(bucket: S3Bucket, ctx: SourceContext, max_objects_per_bucket: int):
    """DLT transformer, fetches a bounded S3 object inventory."""
    if max_objects_per_bucket <= 0:
        return
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    seen = 0
    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(
        Bucket=bucket.bucket.name,
        PaginationConfig={"MaxItems": max_objects_per_bucket},
    )
    for page in pages:
        for obj in page.get("Contents", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": bucket.region,
                "BucketName": bucket.bucket.name,
                "BucketArn": bucket.arn,
                "Object": obj,
            }
            seen += 1
            if seen >= max_objects_per_bucket:
                return


@app.resource(
    name="s3_account_public_access_blocks",
    parallelized=True,
    columns=S3AccountPublicAccessBlock,
)
def s3_account_public_access_blocks(ctx: SourceContext):
    """DLT resource, fetches account-level S3 public access block settings."""
    region_name = ctx.region_name or ctx.session.region_name or "us-east-1"
    s3control = ctx.session.client(
        "s3control", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    config = None
    try:
        response = s3control.get_public_access_block(AccountId=ctx.account_id)
        config = response.get("PublicAccessBlockConfiguration")
    except ClientError:
        pass
    yield {
        "AccountId": ctx.account_id,
        "Region": region_name,
        "PublicAccessBlockConfiguration": config,
    }


@app.transformer(name="eks", columns=EKSCluster, parallelized=True)
def eks(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches EKS clusters for a region.

    Yields:
        (EKSCluster): EKS cluster records wrapping the raw describe_cluster
            response so the original AWS field names survive normalization.
    """
    region_name = region.region_name

    @dlt.defer
    def _get_cluster(cluster_name):
        eks_client = ctx.session.client("eks", region_name=region_name)
        cluster = eks_client.describe_cluster(name=cluster_name)["cluster"]
        return {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "Arn": cluster.get("arn"),
            "Cluster": cluster,
        }

    eks_client = ctx.session.client("eks", region_name=region_name)
    paginator = eks_client.get_paginator("list_clusters")
    for page in paginator.paginate():
        for cluster_name in page.get("clusters", []):
            yield _get_cluster(cluster_name)


@app.transformer(name="eks_node_groups", columns=EKSNodeGroup, parallelized=True)
def eks_node_groups(cluster_row: dict, ctx: SourceContext):
    """DLT transformer, fetches EKS managed node groups for a cluster.

    Args:
        cluster_row (dict): EKS cluster record from the eks transformer.
    Yields:
        (EKSNodeGroup): Managed node group records with role and scaling data.
    """
    region_name = cluster_row["Region"]
    cluster_name = cluster_row["Cluster"]["name"]

    @dlt.defer
    def _describe_node_group(node_group_name):
        eks_client = ctx.session.client("eks", region_name=region_name)
        node_group = eks_client.describe_nodegroup(
            clusterName=cluster_name,
            nodegroupName=node_group_name,
        )["nodegroup"]
        return {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "Arn": node_group.get("nodegroupArn"),
            "NodeGroup": node_group,
        }

    eks_client = ctx.session.client("eks", region_name=region_name)
    paginator = eks_client.get_paginator("list_nodegroups")
    for page in paginator.paginate(clusterName=cluster_name):
        for node_group_name in page.get("nodegroups", []):
            yield _describe_node_group(node_group_name)


@app.transformer(
    name="eks_cluster_access_entries", columns=EKSAccessEntry, parallelized=True
)
def eks_cluster_access_entries(cluster_row: dict, ctx: SourceContext):
    """DLT transformer, fetches EKS access entries for a cluster.

    Args:
        cluster_row (dict): EKS cluster record from the eks transformer.
    Yields:
        (EKSAccessEntry): Access entries and associated policies.
    """
    cluster = cluster_row["Cluster"]
    region_name = cluster_row["Region"]
    # CONFIG_MAP based authentication is not supported yet.
    if cluster.get("accessConfig", {}).get("authenticationMode") == "CONFIG_MAP":
        return

    @dlt.defer
    def _describe_access_entry(principal):
        eks_client = ctx.session.client("eks", region_name=region_name)
        detail = eks_client.describe_access_entry(
            clusterName=cluster["name"],
            principalArn=principal,
        )
        associated = eks_client.list_associated_access_policies(
            clusterName=cluster["name"],
            principalArn=principal,
        )
        return {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "AccessEntry": detail["accessEntry"],
            "AccessPolicies": associated["associatedAccessPolicies"],
        }

    eks_client = ctx.session.client("eks", region_name=region_name)
    access_entries = eks_client.list_access_entries(clusterName=cluster["name"])
    for principal in access_entries["accessEntries"]:
        yield _describe_access_entry(principal)


@app.transformer(
    name="eks_pod_identity_associations", columns=EKSPodIdentity, parallelized=True
)
def eks_pod_identity_associations(cluster_row: dict, ctx: SourceContext):
    """DLT transformer, fetches EKS pod identity associations for a cluster.

    Args:
        cluster_row (dict): EKS cluster record from the eks transformer.
    Yields:
        (EKSPodIdentity): Pod identity association records.
    """
    cluster = cluster_row["Cluster"]
    region_name = cluster_row["Region"]

    @dlt.defer
    def _describe_pod_assoc(assoc):
        eks_client = ctx.session.client("eks", region_name=region_name)
        detail = eks_client.describe_pod_identity_association(
            clusterName=cluster["name"],
            associationId=assoc["associationId"],
        )
        association = detail["association"]
        association["clusterName"] = cluster["name"]
        return {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "Association": association,
        }

    eks_client = ctx.session.client("eks", region_name=region_name)
    pod_associations = eks_client.list_pod_identity_associations(
        clusterName=cluster["name"]
    )
    for assoc in pod_associations["associations"]:
        yield _describe_pod_assoc(assoc)


@app.transformer(
    name="cloudformation_stacks",
    parallelized=True,
    columns=CloudFormationStack,
)
def cloudformation_stacks(region: AWSRegion, ctx: SourceContext):
    """DLT transformer, fetches CloudFormation stacks for a region."""
    region_name = region.region_name
    cloudformation = ctx.session.client(
        "cloudformation", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = cloudformation.get_paginator("describe_stacks")
    for page in paginator.paginate():
        for stack in page.get("Stacks", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "Stack": stack,
            }


@app.transformer(
    name="cloudformation_stack_resources",
    parallelized=True,
    columns=CloudFormationStackResource,
)
def cloudformation_stack_resources(stack: CloudFormationStack, ctx: SourceContext):
    """DLT transformer, fetches CloudFormation stack resource summaries."""
    cloudformation = ctx.session.client(
        "cloudformation", region_name=stack.region, endpoint_url=ctx.endpoint_url
    )
    paginator = cloudformation.get_paginator("list_stack_resources")
    for page in paginator.paginate(
        StackName=stack.stack.stack_id or stack.stack.stack_name
    ):
        for resource in page.get("StackResourceSummaries", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": stack.region,
                "StackId": stack.stack.stack_id,
                "StackName": stack.stack.stack_name,
                "StackArn": stack.stack.stack_id,
                "Resource": resource,
            }


def _org_account_paths(
    org_id: str,
    parent_of: dict[str, str],
    direct_accounts: dict[str, list[str]],
) -> dict[str, str]:
    """Build per-account OU path strings in aws:PrincipalOrgPaths format."""
    account_ids: set[str] = set()
    for account_list in direct_accounts.values():
        account_ids.update(account_list)

    paths: dict[str, str] = {}
    for account_id in account_ids:
        chain: list[str] = []
        cursor: str | None = parent_of.get(account_id)
        while cursor is not None:
            chain.append(cursor)
            cursor = parent_of.get(cursor)
        chain.reverse()
        paths[account_id] = "/".join([org_id, *chain]) + "/"
    return paths


def _org_hierarchy(org_client, org_id: str):
    """Resolve the OU hierarchy: descendant accounts per root/OU + account paths."""
    children: dict[str, set[str]] = {}
    ou_children: dict[str, list[str]] = defaultdict(list)
    direct_accounts: dict[str, list[str]] = defaultdict(list)
    parent_of: dict[str, str] = {}

    roots_response = org_client.list_roots()
    root_ids = [r["Id"] for r in roots_response.get("Roots", [])]

    queue = list(root_ids)
    while queue:
        parent_id = queue.pop(0)

        ou_paginator = org_client.get_paginator("list_organizational_units_for_parent")
        for page in ou_paginator.paginate(ParentId=parent_id):
            for ou in page.get("OrganizationalUnits", []):
                ou_id = ou["Id"]
                ou_children[parent_id].append(ou_id)
                parent_of[ou_id] = parent_id
                queue.append(ou_id)

        acct_paginator = org_client.get_paginator("list_accounts_for_parent")
        for page in acct_paginator.paginate(ParentId=parent_id):
            for account in page.get("Accounts", []):
                account_id = account["Id"]
                direct_accounts[parent_id].append(account_id)
                parent_of[account_id] = parent_id

    def _resolve(parent_id: str) -> set[str]:
        if parent_id in children:
            return children[parent_id]
        result: set[str] = set()
        result.update(direct_accounts.get(parent_id, []))
        for child_ou in ou_children.get(parent_id, []):
            result.update(_resolve(child_ou))
        children[parent_id] = result
        return result

    for root_id in root_ids:
        _resolve(root_id)
    for parent_id in list(ou_children.keys()):
        _resolve(parent_id)

    return children, _org_account_paths(org_id, parent_of, direct_accounts)


def _org_policies(org_client, policy_filter: str, hierarchy) -> list[dict]:
    """Collect SCP/RCP policies with content, targets, and resolved accounts."""
    paginator = org_client.get_paginator("list_policies")
    policy_summaries: list[dict] = []
    for page in paginator.paginate(Filter=policy_filter):
        policy_summaries.extend(page.get("Policies", []))

    policies: list[dict] = []
    for summary in policy_summaries:
        policy_id = summary["Id"]

        detail = org_client.describe_policy(PolicyId=policy_id)
        policy_detail = detail.get("Policy", {})
        policy_summary = policy_detail.get("PolicySummary", {})
        content = policy_detail.get("Content", "{}")

        target_paginator = org_client.get_paginator("list_targets_for_policy")
        targets: list[dict] = []
        for page in target_paginator.paginate(PolicyId=policy_id):
            targets.extend(page.get("Targets", []))

        account_ids: set[str] = set()
        for target in targets:
            target_id = target["TargetId"]
            target_type = target.get("Type", "")
            if target_type == "ACCOUNT":
                account_ids.add(target_id)
            elif target_type in ("ROOT", "ORGANIZATIONAL_UNIT"):
                account_ids.update(hierarchy.get(target_id, set()))

        policies.append(
            {
                "Id": policy_id,
                "Arn": policy_summary.get("Arn", summary.get("Arn", "")),
                "Name": policy_summary.get("Name", summary.get("Name", "")),
                "Content": content,
                "AwsManaged": policy_summary.get("AwsManaged", False),
                "AccountIds": sorted(account_ids),
                "Targets": [
                    {"TargetId": t["TargetId"], "Type": t.get("Type", "")}
                    for t in targets
                ],
            }
        )

    return policies


@app.resource(name="organizations", parallelized=True, columns=Organization)
def organizations(ctx: SourceContext):
    """DLT resource, fetches AWS Organizations metadata, SCPs, and RCPs.

    Collects the organization description, the OU hierarchy (resolved to
    per-account aws:PrincipalOrgPaths strings), and SCP/RCP policies with
    their content and resolved target accounts. Requires management-account
    or delegated-admin permissions; degrades to nothing when Organizations
    is not in use or access is denied.
    """
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )
    try:
        organization = organizations_client.describe_organization().get(
            "Organization", {}
        )
        hierarchy, account_paths = _org_hierarchy(
            organizations_client, organization.get("Id", "")
        )
        scp_policies = _org_policies(
            organizations_client, "SERVICE_CONTROL_POLICY", hierarchy
        )
        try:
            rcp_policies = _org_policies(
                organizations_client, "RESOURCE_CONTROL_POLICY", hierarchy
            )
        except ClientError:
            rcp_policies = []

        yield {
            "AccountId": ctx.account_id,
            "Organization": organization,
            "SCPPolicies": scp_policies,
            "RCPPolicies": rcp_policies,
            "AccountOrgPaths": account_paths,
        }

    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
        ClientError,
    ):
        return


@app.resource(name="graph_nodes", columns=GraphNode)
def graph_nodes():
    """DLT resource placeholder for engine-precomputed OpenGraph nodes.

    The rows are produced by the preprocess engine (see
    ``openhound_aws.engine``), not collected from AWS; convert only uses
    this resource to bind the ``graph_nodes`` table to the GraphNode model.
    """
    yield from ()


@app.resource(name="graph_edges", columns=GraphEdge)
def graph_edges():
    """DLT resource placeholder for engine-precomputed OpenGraph edges.

    The rows are produced by the preprocess engine (see
    ``openhound_aws.engine``), not collected from AWS; convert only uses
    this resource to bind the ``graph_edges`` table to the GraphEdge model.
    """
    yield from ()


@app.source(name="aws_graph")
def graph_source():
    """DLT source for convert: engine-precomputed graph node/edge tables."""
    return (graph_nodes(), graph_edges())


@app.source(name="aws")
def source(
    *,
    profile_name: str | None = None,
    region_name: str | None = None,
    endpoint_url: str | None = None,
    s3_max_objects_per_bucket: int = 0,
):
    """DLT source, defines AWS collection resources and transformers.

    Args:
        profile_name (str | None): AWS profile name to use for credentials.
        region_name (str | None): AWS region name for service calls.
        endpoint_url (str | None): Optional endpoint URL override for AWS APIs.
        s3_max_objects_per_bucket (int): Maximum S3 objects to collect per bucket.

    Returns:
        A tuple of DLT resources/transformers registered for AWS.
    """
    session = boto3.session.Session(  # type: ignore
        profile_name=profile_name, region_name=region_name
    )
    sts = session.client("sts", endpoint_url=endpoint_url)
    account_id = sts.get_caller_identity()["Account"]

    ctx = SourceContext(
        account_id=account_id,
        session=session,
        endpoint_url=endpoint_url,
        region_name=region_name,
    )

    accounts_resource = accounts(ctx)
    gaad_resource = gaad(ctx)
    generic_resource = resources(ctx)
    organizations_resource = organizations(ctx)

    regions_resource = regions(ctx)
    kms_keys_resource = regions_resource | kms_keys(ctx)
    s3_buckets_resource = s3_buckets(ctx)
    eks_resource = regions_resource | eks(ctx)
    cloudformation_stacks_resource = regions_resource | cloudformation_stacks(ctx)

    return (
        accounts_resource,
        regions_resource,
        gaad_resource,
        generic_resource,
        regions_resource | ec2_instances(ctx),
        kms_keys_resource,
        kms_keys_resource | kms_key_policies(ctx),
        kms_keys_resource | kms_key_grants(ctx),
        kms_keys_resource | kms_key_tags(ctx),
        kms_keys_resource | kms_key_rotation_status(ctx),
        regions_resource | lambda_functions(ctx),
        regions_resource | ssm_parameters(ctx),
        regions_resource | ssm_managed_instances(ctx),
        s3_buckets_resource,
        s3_buckets_resource | s3_bucket_policies(ctx),
        s3_buckets_resource | s3_bucket_acls(ctx),
        s3_buckets_resource | s3_bucket_public_access_blocks(ctx),
        s3_buckets_resource | s3_bucket_ownership_controls(ctx),
        s3_buckets_resource | s3_bucket_tags(ctx),
        s3_buckets_resource | s3_objects(ctx, s3_max_objects_per_bucket),
        s3_account_public_access_blocks(ctx),
        eks_resource,
        eks_resource | eks_node_groups(ctx),
        eks_resource | eks_cluster_access_entries(ctx),
        eks_resource | eks_pod_identity_associations(ctx),
        cloudformation_stacks_resource,
        cloudformation_stacks_resource | cloudformation_stack_resources(ctx),
        organizations_resource,
    )
