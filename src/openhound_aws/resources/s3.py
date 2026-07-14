import dlt
from botocore.exceptions import ClientError
from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import (
    Account,
    ResourcePolicyAsset,
    S3AccountPublicAccessBlock,
    S3Bucket,
    S3BucketAcl,
    S3BucketOwnershipControls,
    S3BucketPublicAccessBlock,
    S3BucketTag,
    S3Object,
)
from .common import resource_identity


@app.transformer(name="s3_buckets", parallelized=True, columns=S3Bucket)
def s3_buckets(account: Account, auth: AWSAuth):
    """DLT resource, fetches S3 buckets and their region context."""
    ctx = auth[account.account_id]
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
def s3_bucket_acls(bucket: S3Bucket, auth: AWSAuth):
    """DLT transformer, fetches the optional S3 bucket ACL."""
    ctx = auth[bucket.account_id]
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    acl = s3.get_bucket_acl(Bucket=bucket.bucket.name)
    acl.pop("ResponseMetadata", None)
    yield {
        "AccountId": bucket.account_id,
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
def s3_bucket_public_access_blocks(bucket: S3Bucket, auth: AWSAuth):
    """DLT transformer, fetches bucket-level public access block settings."""
    ctx = auth[bucket.account_id]
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        response = s3.get_public_access_block(Bucket=bucket.bucket.name)
        config_content = response.get("PublicAccessBlockConfiguration")
        yield {
            "AccountId": bucket.account_id,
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
def s3_bucket_ownership_controls(bucket: S3Bucket, auth: AWSAuth):
    """DLT transformer, fetches S3 bucket ownership controls."""
    ctx = auth[bucket.account_id]
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        response = s3.get_bucket_ownership_controls(Bucket=bucket.bucket.name)
        ownership_controls = response.get("OwnershipControls")
        yield {
            "AccountId": bucket.account_id,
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
def s3_bucket_tags(bucket: S3Bucket, auth: AWSAuth):
    """DLT transformer, fetches S3 bucket tags as one row per tag."""
    ctx = auth[bucket.account_id]
    s3 = ctx.session.client(
        "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    try:
        response = s3.get_bucket_ownership_controls(Bucket=bucket.bucket.name)
        for tag in response.get("TagSet", []):
            yield {
                "AccountId": bucket.account_id,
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
def s3_objects(
    bucket: S3Bucket,
    auth: AWSAuth,
    max_objects_per_bucket: int,
):
    """DLT transformer, fetches a bounded S3 object inventory."""
    if max_objects_per_bucket <= 0:
        return
    ctx = auth[bucket.account_id]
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
                "AccountId": bucket.account_id,
                "Region": bucket.region,
                "BucketName": bucket.bucket.name,
                "BucketArn": bucket.arn,
                "Object": obj,
            }
            seen += 1
            if seen >= max_objects_per_bucket:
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
            "resource_type": "s3_bucket",
            "policy": resource.policy.model_dump(by_alias=True),
        }


def all_resources(
    accounts_resource: DltResource, auth: AWSAuth, max_objects_per_bucket: int
):
    buckets_resource = accounts_resource | s3_buckets(auth)
    objects_resource = buckets_resource | s3_objects(auth, max_objects_per_bucket)
    return (
        buckets_resource,
        buckets_resource | s3_bucket_acls(auth),
        buckets_resource | s3_bucket_public_access_blocks(auth),
        buckets_resource | s3_bucket_ownership_controls(auth),
        buckets_resource | s3_bucket_tags(auth),
        objects_resource,
        accounts_resource | s3_account_public_access_blocks(auth),
        buckets_resource | s3_resource_policies,
        buckets_resource | resource_identity(resource_type=S3Bucket.resource_type),
        objects_resource | resource_identity(resource_type=S3Object.resource_type),
    )
