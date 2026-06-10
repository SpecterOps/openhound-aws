"""KMS data collection via boto3 or local JSON files."""

from __future__ import annotations

import json
import logging
from typing import Any

from botocore.exceptions import ClientError

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import KMSData

logger = logging.getLogger(__name__)


class KMSCollector(BaseCollector):
    """Fetch or load KMS key data from AWS."""

    _service_name = "kms"
    _supported_edge_categories = ["structural", "kms"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> KMSData:
        """Fetch KMS key data from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``ec2.describe_regions()`` to discover enabled regions, then for each
        region: ``kms.list_keys()``, ``kms.describe_key()``,
        ``kms.get_key_policy()``, ``kms.list_grants()``,
        ``kms.list_aliases()``, ``kms.list_resource_tags()``.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            KMSData with account ID and all keys across regions.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching KMS keys for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        region_names = self._discover_regions(session)

        # Build alias map across all regions (alias -> key ARN)
        all_keys: list[dict[str, Any]] = []

        for region in region_names:
            regional_kms = session.client("kms", region_name=region)

            # List all aliases for the region (to map aliases to keys)
            alias_map: dict[str, list[dict[str, str]]] = {}
            try:
                alias_paginator = regional_kms.get_paginator("list_aliases")
                for page in alias_paginator.paginate():
                    for alias in page.get("Aliases", []):
                        target_key_id = alias.get("TargetKeyId", "")
                        if target_key_id:
                            alias_map.setdefault(target_key_id, []).append({
                                "AliasName": alias.get("AliasName", ""),
                                "AliasArn": alias.get("AliasArn", ""),
                            })
            except ClientError:
                logger.debug("Cannot list aliases in region %s", region)

            # List and describe all keys
            try:
                key_paginator = regional_kms.get_paginator("list_keys")
                for page in key_paginator.paginate():
                    for key_entry in page.get("Keys", []):
                        key_id = key_entry.get("KeyId", "")
                        key_arn = key_entry.get("KeyArn", "")
                        if not key_id:
                            continue

                        key_data = self._describe_key(regional_kms, key_id, key_arn, region)
                        if key_data is None:
                            continue

                        # Attach aliases
                        key_data["Aliases"] = alias_map.get(key_id, [])

                        # Get key policy (only for customer-managed keys)
                        if key_data.get("KeyManager") == "CUSTOMER":
                            key_data["KeyPolicy"] = self._get_key_policy(regional_kms, key_id)
                            key_data["Grants"] = self._list_grants(regional_kms, key_id)
                            key_data["Tags"] = self._list_tags(regional_kms, key_id)
                            key_data["KeyRotationEnabled"] = self._get_rotation_status(
                                regional_kms, key_id, key_data
                            )
                        else:
                            # AWS-managed keys: policies/grants not editable
                            key_data["KeyPolicy"] = None
                            key_data["Grants"] = []
                            key_data["Tags"] = []
                            key_data["KeyRotationEnabled"] = None

                        all_keys.append(key_data)

            except ClientError:
                logger.debug("Cannot list keys in region %s", region)

        logger.info(
            "Fetched %d KMS keys across %d regions for account %s",
            len(all_keys),
            len(region_names),
            account_id,
        )

        return KMSData(AccountId=account_id, Keys=all_keys)

    @staticmethod
    def _describe_key(
        kms_client: Any, key_id: str, key_arn: str, region: str,
    ) -> dict[str, Any] | None:
        """Describe a KMS key and return normalized metadata."""
        try:
            response = kms_client.describe_key(KeyId=key_id)
            metadata = response.get("KeyMetadata", {})
            return {
                "KeyId": metadata.get("KeyId", key_id),
                "Arn": metadata.get("Arn", key_arn),
                "Region": region,
                "KeyState": metadata.get("KeyState", ""),
                "KeyManager": metadata.get("KeyManager", ""),
                "KeySpec": metadata.get("KeySpec", ""),
                "KeyUsage": metadata.get("KeyUsage", ""),
                "Origin": metadata.get("Origin", ""),
                "Description": metadata.get("Description", ""),
                "CreationDate": str(metadata.get("CreationDate", "")),
                "Enabled": metadata.get("Enabled", False),
                "MultiRegion": metadata.get("MultiRegion", False),
            }
        except ClientError:
            logger.debug("Cannot describe key %s", key_id)
            return None

    @staticmethod
    def _get_key_policy(kms_client: Any, key_id: str) -> dict[str, Any] | None:
        """Get the key policy document (parsed JSON)."""
        try:
            response = kms_client.get_key_policy(KeyId=key_id, PolicyName="default")
            policy_str = response.get("Policy", "")
            if policy_str:
                return json.loads(policy_str)
            return None
        except ClientError:
            logger.debug("Cannot get key policy for %s", key_id)
            return None

    @staticmethod
    def _list_grants(kms_client: Any, key_id: str) -> list[dict[str, Any]]:
        """List all grants on a key."""
        grants: list[dict[str, Any]] = []
        try:
            paginator = kms_client.get_paginator("list_grants")
            for page in paginator.paginate(KeyId=key_id):
                for grant in page.get("Grants", []):
                    grants.append({
                        "GrantId": grant.get("GrantId", ""),
                        "GranteePrincipal": grant.get("GranteePrincipal", ""),
                        "RetiringPrincipal": grant.get("RetiringPrincipal", ""),
                        "Operations": grant.get("Operations", []),
                        "Constraints": grant.get("Constraints", {}),
                        "IssuingAccount": grant.get("IssuingAccount", ""),
                        "CreationDate": str(grant.get("CreationDate", "")),
                    })
        except ClientError:
            logger.debug("Cannot list grants for key %s", key_id)
        return grants

    @staticmethod
    def _list_tags(kms_client: Any, key_id: str) -> list[dict[str, str]]:
        """List tags on a key."""
        try:
            paginator = kms_client.get_paginator("list_resource_tags")
            tags: list[dict[str, str]] = []
            for page in paginator.paginate(KeyId=key_id):
                tags.extend(page.get("Tags", []))
            return tags
        except ClientError:
            logger.debug("Cannot list tags for key %s", key_id)
            return []

    @staticmethod
    def _get_rotation_status(
        kms_client: Any, key_id: str, key_data: dict[str, Any],
    ) -> bool | None:
        """Get key rotation status (only valid for symmetric encryption keys)."""
        # Rotation status only applies to symmetric ENCRYPT_DECRYPT keys
        if key_data.get("KeySpec") != "SYMMETRIC_DEFAULT" or key_data.get("KeyUsage") != "ENCRYPT_DECRYPT":
            return None
        try:
            response = kms_client.get_key_rotation_status(KeyId=key_id)
            return response.get("KeyRotationEnabled", False)
        except ClientError:
            logger.debug("Cannot get rotation status for key %s", key_id)
            return None
