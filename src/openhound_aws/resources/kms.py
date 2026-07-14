import dlt
from botocore.exceptions import ClientError
from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import (
    AWSRegion,
    KMSKey,
    KMSKeyGrant,
    KMSKeyRotationStatus,
    KMSKeyTag,
    ResourcePolicyAsset,
)
from .common import resource_identity


@app.transformer(name="kms_keys", parallelized=True, columns=KMSKey, primary_key="Arn")
def kms_keys(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches KMS keys for a region.

    Yields:
        (KMSKey): KMS key records enriched with metadata and optional policy data.
    """
    ctx = auth[region.account_id]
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
def kms_key_grants(kms_key: KMSKey, auth: AWSAuth):
    """DLT transformer, fetches KMS grants for a KMS key."""
    ctx = auth[kms_key.account_id]
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    paginator = kms.get_paginator("list_grants")
    for page in paginator.paginate(KeyId=key_id):
        for grant in page.get("Grants", []):
            yield {
                "AccountId": kms_key.account_id,
                "Region": kms_key.region,
                "KeyArn": kms_key.arn,
                "KeyId": key_id,
                "Grant": grant,
            }


@app.transformer(name="kms_key_tags", columns=KMSKeyTag, parallelized=True)
def kms_key_tags(kms_key: KMSKey, auth: AWSAuth):
    """DLT transformer, fetches KMS tags for a KMS key."""
    ctx = auth[kms_key.account_id]
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    paginator = kms.get_paginator("list_resource_tags")
    for page in paginator.paginate(KeyId=key_id):
        for tag in page.get("Tags", []):
            yield {
                "AccountId": kms_key.account_id,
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
def kms_key_rotation_status(kms_key: KMSKey, auth: AWSAuth):
    """DLT transformer, fetches KMS key rotation status for a KMS key."""
    ctx = auth[kms_key.account_id]
    kms = ctx.session.client(
        "kms", region_name=kms_key.region, endpoint_url=ctx.endpoint_url
    )
    key_id = kms_key.key_metadata.key_id
    try:
        key_rotation_status = kms.get_key_rotation_status(KeyId=key_id)
    except ClientError:
        key_rotation_status = None
    yield {
        "AccountId": kms_key.account_id,
        "Region": kms_key.region,
        "KeyArn": kms_key.arn,
        "KeyId": key_id,
        "KeyRotationStatus": key_rotation_status,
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
            "policy": resource.policy.model_dump(by_alias=True),
        }


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    keys_resource = regions_resource | kms_keys(auth)
    return (
        keys_resource,
        keys_resource | kms_key_grants(auth),
        keys_resource | kms_key_tags(auth),
        keys_resource | kms_key_rotation_status(auth),
        keys_resource | kms_resource_policies,
        keys_resource | resource_identity(resource_type=KMSKey.resource_type),
    )
