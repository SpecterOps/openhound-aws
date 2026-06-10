"""S3 data collection via boto3 or local JSON files."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from botocore.exceptions import ClientError

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import S3Data

if TYPE_CHECKING:
    from awshound.core.models.s3_filter import S3FilterConfig

logger = logging.getLogger(__name__)


class S3Collector(BaseCollector):
    """Fetch or load S3 bucket data from AWS."""

    _service_name = "s3"
    _supported_edge_categories = ["structural", "s3"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        max_objects_per_bucket: int = 1000,
        s3_filter: S3FilterConfig | None = None,
        **kwargs: Any,
    ) -> S3Data:
        """Fetch S3 bucket data from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``s3.list_buckets()`` to discover buckets, then per-bucket calls
        to collect policy, ACL, public access block, ownership controls,
        tags, and optionally objects.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            max_objects_per_bucket: Maximum number of objects to list per bucket.
                Set to 0 to disable object listing. Default is 1000.
            **kwargs: Reserved for future use.

        Returns:
            S3Data with account ID and bucket details.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching S3 buckets for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        s3_client = session.client("s3")

        # List all buckets
        list_response = s3_client.list_buckets()
        raw_buckets = list_response.get("Buckets", [])

        buckets: list[dict[str, Any]] = []

        effective_max_objects = max_objects_per_bucket
        if s3_filter is not None:
            effective_max_objects = s3_filter.effective_max_objects(max_objects_per_bucket)

        for raw_bucket in raw_buckets:
            bucket_name = raw_bucket.get("Name", "")
            if not bucket_name:
                continue

            if s3_filter is not None and not s3_filter.should_include_bucket(bucket_name):
                logger.debug("S3 filter: skipping bucket %s", bucket_name)
                continue

            bucket: dict[str, Any] = {
                "Name": bucket_name,
                "Arn": f"arn:aws:s3:::{bucket_name}",
                "CreationDate": str(raw_bucket.get("CreationDate", "")),
            }

            # Get bucket location (region)
            bucket["Region"] = self._get_bucket_location(s3_client, bucket_name)

            # Get bucket policy
            bucket["BucketPolicy"] = self._get_bucket_policy(s3_client, bucket_name)

            # Get bucket ACL
            bucket["Acl"] = self._get_bucket_acl(s3_client, bucket_name)

            # Get public access block
            bucket["PublicAccessBlock"] = self._get_public_access_block(s3_client, bucket_name)

            # Get ownership controls
            bucket["OwnershipControls"] = self._get_ownership_controls(s3_client, bucket_name)

            # Get tags
            bucket["Tags"] = self._get_bucket_tagging(s3_client, bucket_name)

            # List objects (if enabled)
            if effective_max_objects > 0:
                objects = self._list_objects(s3_client, bucket_name, effective_max_objects)
                if s3_filter is not None:
                    objects = [
                        obj for obj in objects
                        if s3_filter.should_include_object(bucket_name, obj.get("Key", ""))
                    ]
                bucket["Objects"] = objects
            else:
                bucket["Objects"] = []

            buckets.append(bucket)

        # Get account-level public access block
        account_public_access_block = self._get_account_public_access_block(
            session, account_id
        )

        logger.info(
            "Fetched %d S3 buckets for account %s",
            len(buckets),
            account_id,
        )

        return S3Data(
            AccountId=account_id,
            Buckets=buckets,
            AccountPublicAccessBlock=account_public_access_block,
        )

    @staticmethod
    def _get_bucket_location(s3_client: Any, bucket_name: str) -> str:
        """Get the region for a bucket."""
        try:
            response = s3_client.get_bucket_location(Bucket=bucket_name)
            # LocationConstraint is None for us-east-1
            return response.get("LocationConstraint") or "us-east-1"
        except ClientError:
            logger.debug("Cannot get location for bucket %s", bucket_name)
            return "us-east-1"

    @staticmethod
    def _get_bucket_policy(s3_client: Any, bucket_name: str) -> dict[str, Any] | None:
        """Get the bucket policy document."""
        try:
            response = s3_client.get_bucket_policy(Bucket=bucket_name)
            return json.loads(response["Policy"])
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code != "NoSuchBucketPolicy":
                logger.debug("Cannot get policy for bucket %s: %s", bucket_name, code)
            return None

    @staticmethod
    def _get_bucket_acl(s3_client: Any, bucket_name: str) -> dict[str, Any] | None:
        """Get the bucket ACL."""
        try:
            return s3_client.get_bucket_acl(Bucket=bucket_name)
        except ClientError:
            logger.debug("Cannot get ACL for bucket %s", bucket_name)
            return None

    @staticmethod
    def _get_public_access_block(s3_client: Any, bucket_name: str) -> dict[str, Any] | None:
        """Get the bucket public access block settings."""
        try:
            response = s3_client.get_public_access_block(Bucket=bucket_name)
            return response.get("PublicAccessBlockConfiguration")
        except ClientError:
            logger.debug("Cannot get public access block for bucket %s", bucket_name)
            return None

    @staticmethod
    def _get_ownership_controls(s3_client: Any, bucket_name: str) -> str | None:
        """Get the bucket ownership controls setting."""
        try:
            response = s3_client.get_bucket_ownership_controls(Bucket=bucket_name)
            rules = response.get("OwnershipControls", {}).get("Rules", [])
            if rules:
                return rules[0].get("ObjectOwnership")
            return None
        except ClientError:
            logger.debug("Cannot get ownership controls for bucket %s", bucket_name)
            return None

    @staticmethod
    def _get_bucket_tagging(s3_client: Any, bucket_name: str) -> list[dict[str, str]]:
        """Get the bucket tags."""
        try:
            response = s3_client.get_bucket_tagging(Bucket=bucket_name)
            return response.get("TagSet", [])
        except ClientError:
            return []

    @staticmethod
    def _list_objects(s3_client: Any, bucket_name: str, max_objects: int) -> list[dict[str, Any]]:
        """List objects in a bucket using paginated list_objects_v2.

        Args:
            s3_client: boto3 S3 client.
            bucket_name: Name of the bucket.
            max_objects: Maximum number of objects to return.

        Returns:
            List of object dicts with Key, Size, LastModified, StorageClass, ETag.
        """
        objects: list[dict[str, Any]] = []
        try:
            paginator = s3_client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket_name, PaginationConfig={"MaxItems": max_objects}):
                for obj in page.get("Contents", []):
                    objects.append({
                        "Key": obj.get("Key", ""),
                        "Size": obj.get("Size", 0),
                        "LastModified": str(obj.get("LastModified", "")),
                        "StorageClass": obj.get("StorageClass", "STANDARD"),
                        "ETag": obj.get("ETag", ""),
                    })
                    if len(objects) >= max_objects:
                        return objects
        except ClientError:
            logger.debug("Cannot list objects for bucket %s", bucket_name)
        return objects

    @staticmethod
    def _get_account_public_access_block(
        session: Any, account_id: str
    ) -> dict[str, Any]:
        """Get account-level public access block settings."""
        try:
            region = session.region_name or "us-east-1"
            s3control = session.client("s3control", region_name=region)
            response = s3control.get_public_access_block(AccountId=account_id)
            return response.get("PublicAccessBlockConfiguration", {})
        except Exception:
            logger.debug("Cannot get account public access block for %s", account_id)
            return {}
