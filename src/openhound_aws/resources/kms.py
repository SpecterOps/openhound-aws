from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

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
    kms_client = collection_client(
        ctx, "kms", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    aliases_by_key_id: dict[str, list[dict]] = {}

    def _rotation_status(key_id: str, errors: ReadErrors) -> bool | None:
        with errors.capture(
            "key_rotation_enabled", operation="GetKeyRotationStatus"
        ) as _outcome:
            key_rotation_status = kms_client.get_key_rotation_status(KeyId=key_id)
            return key_rotation_status.get("KeyRotationEnabled")
        if _outcome.failed:
            return None

    def _get_grants(key_id: str, errors: ReadErrors) -> list[dict]:
        kms_grants: list[dict] = []
        with errors.capture("grants", operation="ListGrants"):
            paginator = kms_client.get_paginator("list_grants")
            for page in collection_iter(
                lambda key_id=key_id, paginator=paginator: paginator.paginate(
                    KeyId=key_id
                )
            ):
                with errors.capture("grants", operation="ListGrants"):
                    kms_grants.extend(page.get("Grants", []))
        return kms_grants

    def _get_tags(key_id: str, errors: ReadErrors) -> list[dict[str, str]]:
        kms_tags: list[dict[str, str]] = []
        with errors.capture("tags", operation="ListResourceTags"):
            paginator = kms_client.get_paginator("list_resource_tags")
            for page in collection_iter(
                lambda key_id=key_id, paginator=paginator: paginator.paginate(
                    KeyId=key_id
                )
            ):
                with errors.capture("tags", operation="ListResourceTags"):
                    kms_tags.extend(page.get("Tags", []))
        return kms_tags

    def _get_policy(key_id: str, errors: ReadErrors) -> str | None:
        with errors.capture("key_policy", operation="GetKeyPolicy") as _outcome:
            key_policy = kms_client.get_key_policy(KeyId=key_id, PolicyName="default")
            return key_policy.get("Policy")
        if _outcome.failed:
            return None

    @safe_defer
    def _get_details(kms_key: dict, errors: ReadErrors) -> dict:
        key_id = kms_key["Arn"]
        details = {
            **kms_key,
            "Tags": _get_tags(key_id, errors),
            "Policy": _get_policy(key_id, errors),
            "Grants": _get_grants(key_id, errors),
            "KeyRotationStatus": _rotation_status(key_id, errors),
        }
        return {**details, **errors.fields}

    alias_errors = ReadErrors(f"arn:aws:kms:{region_name}:{ctx.account_id}:*", "kms")
    with alias_errors.capture("aliases", operation="ListAliases"):
        alias_paginator = kms_client.get_paginator("list_aliases")
        for alias_page in collection_iter(
            lambda alias_paginator=alias_paginator: alias_paginator.paginate()
        ):
            with alias_errors.capture("aliases", operation="ListAliases"):
                for alias in collection_iter(
                    lambda alias_page=alias_page: alias_page.get("Aliases", [])
                ):
                    with alias_errors.capture(
                        "aliases",
                        operation="ListAliases",
                        resource=resource_identifier(alias),
                    ):
                        target_key_id = alias.get("TargetKeyId")
                        if target_key_id:
                            aliases_by_key_id.setdefault(target_key_id, []).append(
                                alias
                            )

    # ListKeys discovers identities; the wrapper reports and skips denied inventory.
    paginator = kms_client.get_paginator("list_keys")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for key_entry in collection_iter(lambda page=page: page.get("Keys", [])):
                with collection_unit(resource=resource_identifier(key_entry)):
                    key_id = key_entry.get("KeyId")
                    if not key_id:
                        continue

                    key_arn = (
                        key_entry.get("KeyArn")
                        or f"arn:aws:kms:{region_name}:{ctx.account_id}:key/{key_id}"
                    )
                    metadata_errors = ReadErrors(key_arn, "kms")
                    metadata_errors.errors.extend(alias_errors.errors)
                    with metadata_errors.capture(
                        "key_metadata", operation="DescribeKey"
                    ) as _outcome:
                        metadata = kms_client.describe_key(KeyId=key_id)["KeyMetadata"]
                        metadata_arn = metadata["Arn"]
                    if _outcome.failed:
                        metadata = {"KeyId": key_id, "Arn": key_arn}
                        metadata_arn = key_arn
                    yield _get_details(
                        {
                            "AccountId": ctx.account_id,
                            "Region": region_name,
                            "Arn": metadata_arn,
                            "KeyMetadata": metadata,
                            "Aliases": aliases_by_key_id.get(key_id, []),
                        },
                        metadata_errors,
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
