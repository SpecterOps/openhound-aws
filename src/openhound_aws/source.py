# import json
from dataclasses import dataclass

import boto3
import dlt
from botocore.exceptions import ClientError
from dlt.common.json import json

from .main import app
from .models import (
    AADPolicy,
    Account,
    AccountAuthorizationDetails,
    AWSRegion,
    CloudFormationStack,
    CloudFormationStackResource,
    EC2Instance,
    EKSAccessEntry,
    EKSCluster,
    EKSPodIdentity,
    Group,
    InlinePolicy,
    KMSKey,
    KMSKeyGrant,
    KMSKeyRotationStatus,
    KMSKeyTag,
    LambdaFunction,
    Organization,
    Policy,
    PolicyAttachment,
    PrincipalPermissionsBoundary,
    Resource,
    ResourcePolicyAsset,
    Role,
    S3AccountPublicAccessBlock,
    S3Bucket,
    S3BucketAcl,
    S3BucketOwnershipControls,
    S3BucketPublicAccessBlock,
    S3BucketTag,
    S3Object,
    ServiceControlPolicy,
    SSMManagedInstance,
    SSMParameter,
    User,
)


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str | None
    region_name: str | None
    session: boto3.session.Session  # type: ignore


def _policy_document(policy: AADPolicy):
    if policy.policy_document is not None:
        return policy.policy_document

    for version in policy.policy_version_list:
        if (
            version.is_default_version
            or version.version_id == policy.default_version_id
        ):
            return version.document or {}

    return {}


def _policy_account_id(policy_arn: str, ctx: SourceContext) -> str:
    parts = policy_arn.split(":")
    account_id = parts[4] if len(parts) > 4 else ""
    return account_id if account_id and account_id != "aws" else ctx.account_id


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
    name="gaad",
    parallelized=True,
    columns=AccountAuthorizationDetails,
    primary_key="AccountId",
)
def gaad(ctx: SourceContext):
    """DLT resource, fetches IAM GetAccountAuthorizationDetails.

    GAAD is collected once per account and then exploded into the existing
    OpenHound IAM tables by downstream transformers.
    """
    iam = ctx.session.client("iam", endpoint_url=ctx.endpoint_url)
    paginator = iam.get_paginator("get_account_authorization_details")
    for page in paginator.paginate():
        yield _with_account(page, ctx)


@app.transformer(name="users", columns=User)
def users(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits IAM users from GAAD."""

    for user in gaad_row.user_detail_list:
        # print(user.model_dump())
        yield _with_account(user.model_dump(by_alias=True), ctx)


@app.transformer(name="groups", columns=Group)
def groups(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits IAM groups from GAAD."""
    for group in gaad_row.group_detail_list:
        yield _with_account(group.model_dump(by_alias=True), ctx)


@app.transformer(name="roles", columns=Role)
def roles(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits IAM roles from GAAD."""
    for role in gaad_row.role_detail_list:
        yield _with_account(role.model_dump(by_alias=True), ctx)


@app.transformer(name="policies", columns=Policy)
def policies(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits managed IAM policies from GAAD."""
    for policy in gaad_row.policies:
        record = policy.model_dump(by_alias=True)
        record["AccountId"] = _policy_account_id(policy.arn, ctx)
        record["IsAWSManaged"] = policy.arn.startswith("arn:aws:iam::aws:policy/")
        record["PolicyDocument"] = _policy_document(policy)
        yield record


@app.transformer(name="inline_policies", columns=InlinePolicy)
def inline_policies(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits user, group, and role inline policies from GAAD."""
    for user in gaad_row.user_detail_list:
        for policy in user.user_policy_list:
            yield {
                "EntityType": "User",
                "EntityName": user.user_name,
                "EntityId": user.user_id,
                "EntityArn": user.arn,
                "PolicyName": policy.policy_name,
                "PolicyDocument": policy.policy_document,
                "AccountId": ctx.account_id,
            }

    for group in gaad_row.group_detail_list:
        for policy in group.group_policy_list:
            yield {
                "EntityType": "Group",
                "EntityName": group.group_name,
                "EntityId": group.group_id,
                "EntityArn": group.arn,
                "PolicyName": policy.policy_name,
                "PolicyDocument": policy.policy_document,
                "AccountId": ctx.account_id,
            }

    for role in gaad_row.role_detail_list:
        for policy in role.role_policy_list:
            yield {
                "EntityType": "Role",
                "EntityName": role.role_name,
                "EntityId": role.role_id,
                "EntityArn": role.arn,
                "PolicyName": policy.policy_name,
                "PolicyDocument": policy.policy_document,
                "AccountId": ctx.account_id,
            }


@app.transformer(
    name="permission_boundaries",
    columns=PrincipalPermissionsBoundary,
)
def permission_boundaries(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    for user in gaad_row.user_detail_list:
        if user.permissions_boundary is not None:
            yield {
                "PrincipalType": "User",
                "PrincipalName": user.user_name,
                "PrincipalArn": user.arn,
                "BoundaryPolicyArn": user.permissions_boundary.permissions_boundary_arn,
                "BoundaryPolicyType": user.permissions_boundary.permissions_boundary_type,
                "AccountId": ctx.account_id,
            }

    for role in gaad_row.role_detail_list:
        if role.permissions_boundary is not None:
            yield {
                "PrincipalType": "Role",
                "PrincipalName": role.role_name,
                "PrincipalArn": role.arn,
                "BoundaryPolicyArn": role.permissions_boundary.permissions_boundary_arn,
                "BoundaryPolicyType": role.permissions_boundary.permissions_boundary_type,
                "AccountId": ctx.account_id,
            }


@app.transformer(name="policy_attachments", columns=PolicyAttachment)
def policy_attachments(gaad_row: AccountAuthorizationDetails, ctx: SourceContext):
    """DLT transformer, emits managed policy attachments from GAAD.

    This table remains as policy-evaluation/preproc input. Direct attachment
    graph edges are emitted by the User, Group, and Role models.
    """

    for user in gaad_row.user_detail_list:
        for policy in user.attached_managed_policies:
            yield {
                "PolicyArn": policy.policy_arn,
                "EntityType": "User",
                "EntityName": user.user_name,
                "EntityId": user.user_id,
                "EntityArn": user.arn,
                "AccountId": ctx.account_id,
                "PolicyName": policy.policy_name,
                # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
            }

    for group in gaad_row.group_detail_list:
        for policy in group.attached_managed_policies:
            yield {
                "PolicyArn": policy.policy_arn,
                "EntityType": "Group",
                "EntityName": group.group_name,
                "EntityId": group.group_id,
                "EntityArn": group.arn,
                "AccountId": ctx.account_id,
                "PolicyName": policy.policy_name,
                # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
            }

    for role in gaad_row.role_detail_list:
        for policy in role.attached_managed_policies:
            yield {
                "PolicyArn": policy.policy_arn,
                "EntityType": "Role",
                "EntityName": role.role_name,
                "EntityId": role.role_id,
                "EntityArn": role.arn,
                "AccountId": ctx.account_id,
                "PolicyName": policy.policy_name,
                # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
            }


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
    kms_client = ctx.session.client(
        "kms", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    aliases_by_key_id: dict[str, list[dict]] = {}

    @dlt.defer
    def _get_policy(kms_key: dict):
        key_id = kms_key["KeyMetadata"]["KeyId"]
        try:
            key_policy = kms_client.get_key_policy(KeyId=key_id, PolicyName="default")
            key_with_policy = {**kms_key, "Policy": key_policy.get("Policy")}
        except ClientError:
            key_with_policy = {**kms_key, "Policy": None}

        return key_with_policy

    try:
        alias_paginator = kms_client.get_paginator("list_aliases")
        for alias_page in alias_paginator.paginate():
            for alias in alias_page.get("Aliases", []):
                target_key_id = alias.get("TargetKeyId")
                if target_key_id:
                    aliases_by_key_id.setdefault(target_key_id, []).append(alias)
    except ClientError:
        aliases_by_key_id = {}

    paginator = kms_client.get_paginator("list_keys")
    for page in paginator.paginate():
        for key_entry in page.get("Keys", []):
            key_id = key_entry.get("KeyId")
            if not key_id:
                continue

            metadata = kms_client.describe_key(KeyId=key_id)["KeyMetadata"]
            yield _get_policy(
                {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "Arn": metadata["Arn"],
                    "KeyMetadata": metadata,
                    "Aliases": aliases_by_key_id.get(key_id, []),
                }
            )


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


@app.transformer(name="lambda_functions", parallelized=True, columns=LambdaFunction)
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
            function_with_policy = {**function, "Policy": policy.get("Policy")}
        except ClientError:
            function_with_policy = {**function, "Policy": None}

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
    name="ssm_managed_instances", parallelized=True, columns=SSMManagedInstance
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

    @dlt.defer
    def _get_policy(target_bucket: dict):
        target_bucket_name = target_bucket["Bucket"]["Name"]
        try:
            policy_response = s3.get_bucket_policy(Bucket=target_bucket_name)
            bucket_with_policy = {
                **target_bucket,
                "Policy": policy_response.get("Policy"),
            }
        except ClientError:
            bucket_with_policy = {**target_bucket, "Policy": None}

        return bucket_with_policy

    response = s3.list_buckets()
    for bucket in response.get("Buckets", []):
        bucket_name = bucket.get("Name")
        if not bucket_name:
            continue

        location = s3.get_bucket_location(Bucket=bucket_name)
        region_name = location.get("LocationConstraint") or "us-east-1"
        yield _get_policy(
            {
                "AccountId": ctx.account_id,
                "Arn": f"arn:aws:s3:::{bucket_name}",
                "Region": region_name,
                "Bucket": bucket,
            }
        )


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
    try:
        response = s3.get_public_access_block(Bucket=bucket.bucket.name)
        config_content = response.get("PublicAccessBlockConfiguration")
        yield {
            "AccountId": ctx.account_id,
            "Region": bucket.region,
            "BucketName": bucket.bucket.name,
            "BucketArn": bucket.arn,
            "PublicAccessBlockConfiguration": config_content
            if config_content
            else None,
        }

    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            return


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
    try:
        response = s3.get_bucket_ownership_controls(Bucket=bucket.bucket.name)
        ownership_controls = response.get("OwnershipControls")
        yield {
            "AccountId": ctx.account_id,
            "Region": bucket.region,
            "BucketName": bucket.bucket.name,
            "BucketArn": bucket.arn,
            "OwnershipControls": ownership_controls if ownership_controls else None,
        }
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code == "OwnershipControlsNotFoundError":
            return


@app.transformer(name="s3_bucket_tags", parallelized=True, columns=S3BucketTag)
def s3_bucket_tags(bucket: S3Bucket, ctx: SourceContext):
    """DLT transformer, fetches S3 bucket tags as one row per tag."""
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        response = s3.get_bucket_ownership_controls(Bucket=bucket.bucket.name)
        for tag in response.get("TagSet", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": bucket.region,
                "BucketName": bucket.bucket.name,
                "BucketArn": bucket.arn,
                "Tag": tag,
            }
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code == "OwnershipControlsNotFoundError":
            return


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


@app.resource(name="eks", columns=EKSCluster, parallelized=True)
def eks(ctx: SourceContext):
    """DLT resource, fetches EKS clusters via ListClusters/DescribeCluster.

    Yields:
        (EKSCluster): EKS cluster records enriched with account and region.
    """

    @dlt.defer
    def _get_cluster(cluster_name):
        eks_client = ctx.session.client("eks", region_name=ctx.region_name)
        cluster = eks_client.describe_cluster(name=cluster_name)["cluster"]
        cluster["accountId"] = cluster["arn"].split(":")[4]
        cluster["region"] = cluster["arn"].split(":")[3]
        return cluster

    eks_client = ctx.session.client("eks", region_name=ctx.region_name)
    paginator = eks_client.get_paginator("list_clusters")
    for page in paginator.paginate():
        for cluster_name in page.get("clusters", []):
            yield _get_cluster(cluster_name)


@app.transformer(
    name="eks_cluster_access_entries", columns=EKSAccessEntry, parallelized=True
)
def eks_cluster_access_entries(cluster: dict, ctx: SourceContext):
    """DLT transformer, fetches EKS access entries for a cluster.

    Args:
        cluster (dict): EKS cluster record from the eks resource.
    Yields:
        (EKSAccessEntry): Access entries and associated policies.
    """
    # CONFIG_MAP based authentication is not supported yet.
    if cluster["accessConfig"]["authenticationMode"] == "CONFIG_MAP":
        return

    @dlt.defer
    def _describe_access_entry(cluster_data, principal):
        eks_client = ctx.session.client("eks", region_name=ctx.region_name)
        detail = eks_client.describe_access_entry(
            clusterName=cluster_data["name"],
            principalArn=principal,
        )
        associated = eks_client.list_associated_access_policies(
            clusterName=cluster_data["name"],
            principalArn=principal,
        )
        return {
            **detail["accessEntry"],
            "accountId": cluster_data["accountId"],
            "region": cluster_data["region"],
            "policies": associated["associatedAccessPolicies"],
        }

    eks_client = ctx.session.client("eks", region_name=ctx.region_name)
    access_entries = eks_client.list_access_entries(clusterName=cluster["name"])
    for principal in access_entries["accessEntries"]:
        yield _describe_access_entry(cluster, principal)


@app.transformer(
    name="eks_pod_identity_associations", columns=EKSPodIdentity, parallelized=True
)
def eks_pod_identity_associations(cluster: dict, ctx: SourceContext):
    """DLT transformer, fetches EKS pod identity associations for a cluster.

    Args:
        cluster (dict): EKS cluster record from the eks resource.
    Yields:
        (EKSPodIdentity): Pod identity association records.
    """

    @dlt.defer
    def _describe_pod_assoc(cluster_data, assoc):
        eks_client = ctx.session.client("eks", region_name=ctx.region_name)
        detail = eks_client.describe_pod_identity_association(
            clusterName=cluster_data["name"],
            associationId=assoc["associationId"],
        )
        association = detail["association"]
        association["clusterName"] = cluster_data["name"]
        return association

    eks_client = ctx.session.client("eks", region_name=ctx.region_name)
    pod_associations = eks_client.list_pod_identity_associations(
        clusterName=cluster["name"]
    )
    for assoc in pod_associations["associations"]:
        yield _describe_pod_assoc(cluster, assoc)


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


@app.resource(name="organizations", parallelized=True, columns=Organization)
def organizations(ctx: SourceContext):
    """DLT resource, fetches AWS Organizations metadata and roots."""
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )
    try:
        organization = organizations_client.describe_organization().get("Organization")
        roots = organizations_client.list_roots().get("Roots", [])
        yield {
            "AccountId": ctx.account_id,
            "Organization": organization,
            "Roots": roots,
        }

    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
    ):
        return


@app.resource(
    name="organization_policies", parallelized=True, columns=ServiceControlPolicy
)
def organization_policies(ctx: SourceContext):
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )

    @dlt.defer
    def _get_policy_targets(inner_policy: dict, policy_id: str):
        targets_paginator = organizations_client.get_paginator(
            "list_targets_for_policy"
        )
        targets = []
        for target_page in targets_paginator.paginate(PolicyId=policy_id):
            for target in target_page.get("Targets", []):
                targets.append(target)

        inner_policy["Targets"] = targets
        return inner_policy

    @dlt.defer
    def _get_policy_content(inner_policy: dict, policy_id: str):
        policy_content = organizations_client.describe_policy(PolicyId=policy_id)
        inner_policy["Content"] = policy_content.get("Content")
        yield _get_policy_targets(inner_policy, policy_id)

    try:
        policy_paginator = organizations_client.get_paginator("list_policies")

        for policy_page in policy_paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
            for policy in policy_page:
                yield _get_policy_content(policy, policy.get("Id"))
    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
    ):
        return


@app.transformer(
    name="s3_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def s3_resource_policies(resource: S3Bucket):
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": "s3_bucket",
            "policy": resource.policy.model_dump(by_alias=True, exclude_none=True),
        }


@app.transformer(
    name="kms_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def kms_resource_policies(resource: KMSKey):
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": "kms_key",
            "policy": resource.policy.model_dump(by_alias=True, exclude_none=True),
        }


@app.transformer(
    name="lambda_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def lambda_resource_policies(resource: LambdaFunction):
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": "lambda_function",
            "policy": resource.policy.model_dump(by_alias=True, exclude_none=True),
        }


@app.source(name="aws", max_table_nesting=0)
def source(
    profile_name: str = dlt.secrets.value,
    region_name: str | None = "us-east-1",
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

    # TODO:
    # - Add S3 bucket object filters
    #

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
    gaad_resource = gaad(ctx)
    accounts_resource = accounts(ctx)
    generic_resource = resources(ctx)
    eks_resource = eks(ctx)
    regions_resource = regions(ctx)
    kms_keys_resource = regions_resource | kms_keys(ctx)
    s3_buckets_resource = s3_buckets(ctx)
    cloudformation_stacks_resource = regions_resource | cloudformation_stacks(ctx)
    organizations_resource = organizations(ctx)

    lmabda_resource = regions_resource | lambda_functions(ctx)

    return (
        accounts_resource,
        regions_resource,
        generic_resource,
        regions_resource | ec2_instances(ctx),
        kms_keys_resource,
        kms_keys_resource | kms_key_grants(ctx),
        kms_keys_resource | kms_key_tags(ctx),
        kms_keys_resource | kms_key_rotation_status(ctx),
        lmabda_resource,
        regions_resource | ssm_parameters(ctx),
        regions_resource | ssm_managed_instances(ctx),
        s3_buckets_resource,
        s3_buckets_resource | s3_bucket_acls(ctx),
        s3_buckets_resource | s3_bucket_public_access_blocks(ctx),
        s3_buckets_resource | s3_bucket_ownership_controls(ctx),
        s3_buckets_resource | s3_bucket_tags(ctx),
        s3_buckets_resource | s3_objects(ctx, s3_max_objects_per_bucket),
        s3_account_public_access_blocks(ctx),
        gaad_resource | users(ctx),
        gaad_resource | groups(ctx),
        gaad_resource | roles(ctx),
        gaad_resource | policies(ctx),
        gaad_resource | policy_attachments(ctx),
        gaad_resource | inline_policies(ctx),
        gaad_resource | permission_boundaries(ctx),
        eks_resource,
        eks_resource | eks_cluster_access_entries(ctx),
        eks_resource | eks_pod_identity_associations(ctx),
        cloudformation_stacks_resource,
        cloudformation_stacks_resource | cloudformation_stack_resources(ctx),
        organizations_resource,
        organization_policies(ctx),
        lmabda_resource | lambda_resource_policies,
        kms_keys_resource | kms_resource_policies,
        s3_buckets_resource | s3_resource_policies,
    )
