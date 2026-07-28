import re

from botocore.exceptions import ClientError
from dlt.extract import DltResource

from ..auth import AWSAuth, BucketPolicyConfiguration, Rule
from ..main import app
from ..models import (
    Account,
    ResourcePolicyAsset,
    S3AccountPublicAccessBlock,
    S3Bucket,
    S3Object,
)
from .common import resource_identity, safe_defer


def _is_explicitly_included(value: str, rules: list[Rule]) -> bool:
    included = False
    for rule in rules:
        if re.search(rule.match, value) is None:
            continue

        if not rule.include:
            return False

        included = True

    return included


@app.transformer(name="s3_buckets", parallelized=True, columns=S3Bucket)
def s3_buckets(
    account: Account, auth: AWSAuth, bucket_policy: BucketPolicyConfiguration
):
    """DLT resource, fetches S3 buckets and their region context."""
    ctx = auth[account.account_id]
    s3 = ctx.session.client("s3", endpoint_url=ctx.endpoint_url)

    def _get_acl(s3_client, bucket_name: str):
        try:
            acl = s3_client.get_bucket_acl(Bucket=bucket_name)
            acl.pop("ResponseMetadata", None)
            return acl
        except ClientError:
            return None

    def _get_policy(s3_client, bucket_name: str):
        try:
            response = s3_client.get_bucket_policy(Bucket=bucket_name)
            return response.get("Policy")
        except ClientError:
            return None

    def _get_policy_is_public(s3_client, bucket_name: str):
        try:
            response = s3_client.get_bucket_policy_status(Bucket=bucket_name)
            return response.get("PolicyStatus", {}).get("IsPublic")
        except ClientError:
            return None

    def _get_public_access_block(s3_client, bucket_name: str):
        try:
            response = s3_client.get_public_access_block(Bucket=bucket_name)
            return response.get("PublicAccessBlockConfiguration")
        except ClientError:
            return None

    def _get_ownership_controls(s3_client, bucket_name: str):
        try:
            response = s3_client.get_bucket_ownership_controls(Bucket=bucket_name)
            return response.get("OwnershipControls")
        except ClientError:
            return None

    def _get_tags(s3_client, bucket_name: str):
        try:
            response = s3_client.get_bucket_tagging(Bucket=bucket_name)
            return response.get("TagSet", []), True
        except ClientError as err:
            error_code = err.response.get("Error", {}).get("Code")
            if error_code in {"NoSuchTagSet", "NoSuchTagSetError"}:
                return [], True
            return [], False

    @safe_defer
    def _get_details(target_bucket: dict, bucket_client):
        bucket_name = target_bucket["Bucket"]["Name"]
        policy = _get_policy(bucket_client, bucket_name)
        tags, tags_known = _get_tags(bucket_client, bucket_name)
        return {
            **target_bucket,
            "Acl": _get_acl(bucket_client, bucket_name),
            "Policy": policy,
            "HasBucketPolicy": policy is not None,
            "PolicyIsPublic": _get_policy_is_public(bucket_client, bucket_name),
            "PublicAccessBlockConfiguration": _get_public_access_block(
                bucket_client, bucket_name
            ),
            "OwnershipControls": _get_ownership_controls(bucket_client, bucket_name),
            "Tags": tags,
            "TagsKnown": tags_known,
        }

    if bucket_policy.include:
        response = s3.list_buckets()
        for bucket in response.get("Buckets", []):
            bucket_name = bucket.get("Name")
            if not bucket_name:
                continue

            location = s3.get_bucket_location(Bucket=bucket_name)
            region_name = location.get("LocationConstraint") or "us-east-1"
            bucket_client = ctx.session.client(
                "s3", region_name=region_name, endpoint_url=ctx.endpoint_url
            )
            yield _get_details(
                {
                    "AccountId": ctx.account_id,
                    "Arn": f"arn:aws:s3:::{bucket_name}",
                    "Region": region_name,
                    "Bucket": bucket,
                },
                bucket_client,
            )
    else:
        return


@app.transformer(name="s3_objects", parallelized=True, columns=S3Object)
def s3_objects(
    bucket: S3Bucket,
    auth: AWSAuth,
    bucket_policy: BucketPolicyConfiguration,
):
    """DLT transformer, fetches a bounded S3 object inventory."""
    if bucket_policy.max_objects <= 0:
        return

    bucket_name = bucket.bucket.name
    if not _is_explicitly_included(
        bucket_name,
        bucket_policy.bucket_whitelist,
    ):
        return

    ctx = auth[bucket.account_id]
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    seen = 0
    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(
        Bucket=bucket.bucket.name,
        PaginationConfig={"MaxItems": bucket_policy.max_objects},
    )
    object_rules = bucket_policy.object_whitelist
    for page in pages:
        for obj in page.get("Contents", []):
            object_name = obj.get("Key")
            if not object_name or not _is_explicitly_included(
                object_name,
                object_rules,
            ):
                continue

            yield {
                "AccountId": bucket.account_id,
                "Region": bucket.region,
                "BucketName": bucket.bucket.name,
                "BucketArn": bucket.arn,
                "HasBucketPolicy": bucket.has_bucket_policy,
                "PolicyIsPublic": bucket.policy_is_public,
                "Object": obj,
            }
            seen += 1
            if seen >= bucket_policy.max_objects:
                return


@app.transformer(
    name="s3_account_public_access_blocks",
    parallelized=True,
    columns=S3AccountPublicAccessBlock,
)
def s3_account_public_access_blocks(account: Account, auth: AWSAuth):
    """DLT resource, fetches account-level S3 public access block settings."""
    ctx = auth[account.account_id]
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


@app.transformer(
    name="s3_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def s3_resource_policies(resource: S3Bucket):
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": resource.resource_type,
            "policy": resource.policy.model_dump(by_alias=True),
        }


def all_resources(
    accounts_resource: DltResource,
    auth: AWSAuth,
    bucket_policy: BucketPolicyConfiguration,
):
    buckets_resource = accounts_resource | s3_buckets(auth, bucket_policy)
    objects_resource = buckets_resource | s3_objects(auth, bucket_policy)
    return (
        buckets_resource,
        objects_resource,
        accounts_resource | s3_account_public_access_blocks(auth),
        buckets_resource | s3_resource_policies,
        buckets_resource | resource_identity(resource_type=S3Bucket.resource_type),
        objects_resource | resource_identity(resource_type=S3Object.resource_type),
    )
