"""SSM Parameter Store data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import SSMData

logger = logging.getLogger(__name__)


class SSMCollector(BaseCollector):
    """Fetch or load SSM Parameter Store metadata from AWS."""

    _service_name = "ssm"
    _supported_edge_categories = ["structural", "ssm"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> SSMData:
        """Fetch SSM parameter metadata from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``ec2.describe_regions()`` to discover enabled regions, then
        paginates ``ssm.describe_parameters()`` in each region.

        Does **not** fetch parameter values (security concern).

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            SSMData with account ID and parameter metadata across regions.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching SSM parameters for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        region_names = self._discover_regions(session)

        all_parameters: list[dict[str, Any]] = []

        for region in region_names:
            try:
                regional_ssm = session.client("ssm", region_name=region)
                paginator = regional_ssm.get_paginator("describe_parameters")

                for page in paginator.paginate():
                    for param in page.get("Parameters", []):
                        param["Region"] = region
                        # Stringify datetime fields for JSON serialization
                        if "LastModifiedDate" in param:
                            param["LastModifiedDate"] = str(param["LastModifiedDate"])
                        all_parameters.append(param)
            except Exception:
                logger.warning(
                    "Failed to describe SSM parameters in %s for account %s — skipping",
                    region,
                    account_id,
                )

        logger.info(
            "Fetched %d SSM parameters across %d regions for account %s",
            len(all_parameters),
            len(region_names),
            account_id,
        )

        # Discover SSM-managed instances via DescribeInstanceInformation
        managed_instances: list[dict[str, Any]] = []
        for region in region_names:
            try:
                regional_ssm = session.client("ssm", region_name=region)
                paginator = regional_ssm.get_paginator("describe_instance_information")
                for page in paginator.paginate():
                    for info in page.get("InstanceInformationList", []):
                        managed_instances.append({
                            "InstanceId": info.get("InstanceId", ""),
                            "PlatformType": info.get("PlatformType", ""),
                            "PingStatus": info.get("PingStatus", ""),
                            "Region": region,
                        })
            except Exception:
                logger.warning(
                    "Failed to describe SSM managed instances in %s for account %s — skipping",
                    region,
                    account_id,
                )

        logger.info(
            "Fetched %d SSM managed instances across %d regions for account %s",
            len(managed_instances),
            len(region_names),
            account_id,
        )

        return SSMData(AccountId=account_id, Parameters=all_parameters, ManagedInstances=managed_instances)
