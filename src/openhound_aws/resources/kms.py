from botocore.exceptions import ClientError, ConnectionError, HTTPClientError
from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import (
    AWSRegion,
    KMSKey,
    ResourcePolicyAsset,
)
from .common import ReadErrors, resource_identity, safe_defer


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

    def _rotation_status(key_id: str, errors: ReadErrors) -> bool | None:
        try:
            key_rotation_status = kms_client.get_key_rotation_status(KeyId=key_id)
            return key_rotation_status.get("KeyRotationEnabled")
        except (ClientError, ConnectionError, HTTPClientError) as error:
            errors.handle(
                error, "key_rotation_enabled", (), operation="GetKeyRotationStatus"
            )
            return None

    def _get_grants(key_id: str, errors: ReadErrors) -> list[dict]:
        paginator = kms_client.get_paginator("list_grants")
        try:
            kms_grants = []
            for page in paginator.paginate(KeyId=key_id):
                kms_grants.extend(page.get("Grants", []))
            return kms_grants
        except (ClientError, ConnectionError, HTTPClientError) as error:
            errors.handle(error, "grants", (), operation="ListGrants")
            return []

    def _get_tags(key_id: str, errors: ReadErrors) -> list[dict[str, str]]:
        try:
            paginator = kms_client.get_paginator("list_resource_tags")
            kms_tags = []
            for page in paginator.paginate(KeyId=key_id):
                kms_tags.extend(page.get("Tags", []))
            return kms_tags
        except (ClientError, ConnectionError, HTTPClientError) as error:
            errors.handle(error, "tags", (), operation="ListResourceTags")
            return []

    def _get_policy(key_id: str, errors: ReadErrors) -> str | None:
        try:
            key_policy = kms_client.get_key_policy(KeyId=key_id, PolicyName="default")
            return key_policy.get("Policy")
        except (ClientError, ConnectionError, HTTPClientError) as error:
            errors.handle(error, "key_policy", (), operation="GetKeyPolicy")
            return None

    @safe_defer
    def _get_details(kms_key: dict) -> dict:
        key_id = kms_key["Arn"]
        errors = ReadErrors(key_id, "kms")
        errors.errors.extend(alias_errors.errors)
        details = {
            **kms_key,
            "Tags": _get_tags(key_id, errors),
            "Policy": _get_policy(key_id, errors),
            "Grants": _get_grants(key_id, errors),
            "KeyRotationStatus": _rotation_status(key_id, errors),
        }
        return {**details, **errors.fields}

    alias_errors = ReadErrors(f"arn:aws:kms:{region_name}:{ctx.account_id}:*", "kms")
    try:
        alias_paginator = kms_client.get_paginator("list_aliases")
        for alias_page in alias_paginator.paginate():
            for alias in alias_page.get("Aliases", []):
                target_key_id = alias.get("TargetKeyId")
                if target_key_id:
                    aliases_by_key_id.setdefault(target_key_id, []).append(alias)
    except (ClientError, ConnectionError, HTTPClientError) as error:
        alias_errors.handle(error, "aliases", (), operation="ListAliases")
        aliases_by_key_id = {}

    # ListKeys is identity discovery; propagate failures rather than claim no keys exist.
    paginator = kms_client.get_paginator("list_keys")
    for page in paginator.paginate():
        for key_entry in page.get("Keys", []):
            key_id = key_entry.get("KeyId")
            if not key_id:
                continue

            key_arn = (
                key_entry.get("KeyArn")
                or f"arn:aws:kms:{region_name}:{ctx.account_id}:key/{key_id}"
            )
            metadata_errors = ReadErrors(key_arn, "kms")
            try:
                metadata = kms_client.describe_key(KeyId=key_id)["KeyMetadata"]
            except (ClientError, ConnectionError, HTTPClientError) as error:
                # A key whose policy denies DescribeKey to this identity is ordinary in a
                # real account: keys owned by another team, or orphans pending deletion
                # after a stack was replaced. Record the failure against that one key and
                # keep enumerating; aborting here lost every key in the region.
                metadata_errors.handle(
                    error, "key_metadata", (), operation="DescribeKey"
                )
                yield {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "Arn": key_arn,
                    "KeyMetadata": {"KeyId": key_id, "Arn": key_arn},
                    "Aliases": aliases_by_key_id.get(key_id, []),
                    **metadata_errors.fields,
                }
                continue
            yield _get_details(
                {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "Arn": metadata["Arn"],
                    "KeyMetadata": metadata,
                    "Aliases": aliases_by_key_id.get(key_id, []),
                }
            )


@app.transformer(
    name="kms_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def kms_resource_policies(resource: KMSKey):
    """Project collected data locally without AWS reads."""
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": resource.resource_type,
            "policy": resource.policy.model_dump(by_alias=True),
        }


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    keys_resource = regions_resource | kms_keys(auth)
    return (
        keys_resource,
        keys_resource | kms_resource_policies,
        keys_resource | resource_identity(resource_type=KMSKey.resource_type),
    )
