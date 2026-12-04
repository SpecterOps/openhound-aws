import json
import re
from dataclasses import replace

from dlt.extract import DltResource

from openhound_aws.collection_errors import (
    CollectionScope,
    bind_scope,
    collection_scope,
)
from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth, BucketPolicyConfiguration, Rule
from ..main import app
from ..models import (
    Account,
    ResourcePolicyAsset,
    S3AccountPublicAccessBlock,
    S3Bucket,
    S3Object,
)
from .common import ReadErrors, resource_identity, safe_defer


def _is_explicitly_included(value: str, rules: list[Rule]) -> bool:
    included = False
    for rule in collection_iter(lambda rules=rules: rules):
        with collection_unit(resource=resource_identifier(rule)):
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
    s3 = collection_client(ctx, "s3", endpoint_url=ctx.endpoint_url)

    def _get_acl(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture("acl", operation="GetBucketAcl") as _outcome:
            acl = s3_client.get_bucket_acl(Bucket=bucket_name)
            acl.pop("ResponseMetadata", None)
            return acl
        if _outcome.failed:
            return None

    def _get_policy(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture(
            "bucket_policy",
            operation="GetBucketPolicy",
            absence_codes=("NoSuchBucketPolicy",),
        ) as _outcome:
            response = s3_client.get_bucket_policy(Bucket=bucket_name)
            return response.get("Policy")
        if _outcome.failed:
            return None

    def _get_policy_is_public(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture(
            "policy_is_public",
            operation="GetBucketPolicyStatus",
            absence_codes=("NoSuchBucketPolicy",),
        ) as _outcome:
            response = s3_client.get_bucket_policy_status(Bucket=bucket_name)
            return response.get("PolicyStatus", {}).get("IsPublic")
        if _outcome.failed:
            return None

    def _get_public_access_block(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture(
            "public_access_block",
            operation="GetPublicAccessBlock",
            absence_codes=("NoSuchPublicAccessBlockConfiguration",),
        ) as _outcome:
            response = s3_client.get_public_access_block(Bucket=bucket_name)
            return response.get("PublicAccessBlockConfiguration")
        if _outcome.failed:
            return None

    def _get_ownership_controls(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture(
            "ownership_controls",
            operation="GetBucketOwnershipControls",
            absence_codes=("OwnershipControlsNotFoundError",),
        ) as _outcome:
            response = s3_client.get_bucket_ownership_controls(Bucket=bucket_name)
            return response.get("OwnershipControls")
        if _outcome.failed:
            return None

    def _get_tags(s3_client, bucket_name: str, errors: ReadErrors):
        with errors.capture(
            "tags", operation="GetBucketTagging", absence_codes=("NoSuchTagSet",)
        ) as _outcome:
            response = s3_client.get_bucket_tagging(Bucket=bucket_name)
            return response.get("TagSet", []), True
        return [], _outcome.absent

    @safe_defer
    def _get_details(target_bucket: dict, bucket_client):
        bucket_name = target_bucket["Bucket"]["Name"]
        errors = ReadErrors(target_bucket["Arn"], "s3")
        errors.errors.extend(json.loads(target_bucket.get("CollectionErrors", "[]")))
        policy = _get_policy(bucket_client, bucket_name, errors)
        tags, tags_known = _get_tags(bucket_client, bucket_name, errors)
        details = {
            **target_bucket,
            "Acl": _get_acl(bucket_client, bucket_name, errors),
            "Policy": policy,
            "HasBucketPolicy": (
                None
                if any(e["attribute"] == "bucket_policy" for e in errors.errors)
                else policy is not None
            ),
            "PolicyIsPublic": _get_policy_is_public(bucket_client, bucket_name, errors),
            "PublicAccessBlockConfiguration": _get_public_access_block(
                bucket_client, bucket_name, errors
            ),
            "OwnershipControls": _get_ownership_controls(
                bucket_client, bucket_name, errors
            ),
            "Tags": tags,
            "TagsKnown": tags_known,
        }
        return {**details, **errors.fields}

    if bucket_policy.include:
        # Bucket identity discovery must fail visibly, not claim an empty account.
        response = s3.list_buckets()
        for bucket in collection_iter(
            lambda response=response: response.get("Buckets", [])
        ):
            with collection_unit(resource=resource_identifier(bucket)):
                bucket_name = bucket.get("Name")
                if not bucket_name:
                    continue

                errors = ReadErrors(f"arn:aws:s3:::{bucket_name}", "s3")
                region_name = None
                with errors.capture(
                    "region", operation="GetBucketLocation"
                ) as _outcome:
                    location = s3.get_bucket_location(Bucket=bucket_name)
                    region_name = {"EU": "eu-west-1"}.get(
                        location.get("LocationConstraint"),
                        location.get("LocationConstraint") or "us-east-1",
                    )
                target_bucket = {
                    "AccountId": ctx.account_id,
                    "Arn": f"arn:aws:s3:::{bucket_name}",
                    "Region": region_name,
                    "Bucket": bucket,
                    **errors.fields,
                }
                bucket_scope = replace(
                    collection_scope.get() or CollectionScope(),
                    account=ctx.account_id,
                    region=region_name or "global",
                    resource=target_bucket["Arn"],
                )
                with bind_scope(bucket_scope):
                    bucket_client = errors.read(
                        "bucket_details",
                        lambda region_name=region_name: collection_client(
                            ctx,
                            "s3",
                            region_name=region_name,
                            endpoint_url=ctx.endpoint_url,
                        ),
                        operation="CreateClient",
                    )
                    details = (
                        _get_details(target_bucket, bucket_client)
                        if bucket_client is not None
                        else {**target_bucket, **errors.fields}
                    )
                yield details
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
    s3 = collection_client(
        ctx, "s3", region_name=bucket.region, endpoint_url=ctx.endpoint_url
    )
    seen = 0
    # Failure is scoped to this bucket; the bucket node remains collected.
    # Unseen objects cannot be emitted; the wrapper reports and skips denials.
    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(
        Bucket=bucket.bucket.name,
        PaginationConfig={"MaxItems": bucket_policy.max_objects},
    )
    object_rules = bucket_policy.object_whitelist
    for page in collection_iter(lambda pages=pages: pages):
        with collection_unit(resource=resource_identifier(page)):
            for obj in collection_iter(lambda page=page: page.get("Contents", [])):
                with collection_unit(resource=resource_identifier(obj)):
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
    region_name = ctx.session.region_name or "us-east-1"
    s3control = collection_client(
        ctx, "s3control", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    config = None
    errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "s3control")
    with errors.capture(
        "public_access_block",
        operation="GetPublicAccessBlock",
        absence_codes=("NoSuchPublicAccessBlockConfiguration",),
    ) as _outcome:
        response = s3control.get_public_access_block(AccountId=ctx.account_id)
        config = response.get("PublicAccessBlockConfiguration")
    yield {
        "AccountId": ctx.account_id,
        "Region": region_name,
        "PublicAccessBlockConfiguration": config,
        **errors.fields,
    }


@app.transformer(
    name="s3_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def s3_resource_policies(resource: S3Bucket):
    """Project collected data locally without AWS reads."""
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
    )
