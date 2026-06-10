"""EC2 data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import EC2Data

logger = logging.getLogger(__name__)


class EC2Collector(BaseCollector):
    """Fetch or load EC2 instance data from AWS."""

    _service_name = "ec2"
    _supported_edge_categories = ["structural", "role_trust_and_federation", "ec2"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> EC2Data:
        """Fetch EC2 instance data from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``ec2.describe_regions()`` to discover enabled regions, then
        paginates ``ec2.describe_instances()`` in each region.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            EC2Data with account ID and all instances across regions.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching EC2 instances for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        region_names = self._discover_regions(session)

        all_instances: list[dict[str, Any]] = []

        for region in region_names:
            try:
                regional_ec2 = session.client("ec2", region_name=region)
                paginator = regional_ec2.get_paginator("describe_instances")

                for page in paginator.paginate():
                    for reservation in page.get("Reservations", []):
                        for instance in reservation.get("Instances", []):
                            instance["Region"] = region
                            all_instances.append(instance)
            except Exception:
                logger.warning(
                    "Failed to describe EC2 instances in %s for account %s — skipping",
                    region,
                    account_id,
                )

        logger.info(
            "Fetched %d EC2 instances across %d regions for account %s",
            len(all_instances),
            len(region_names),
            account_id,
        )

        return EC2Data(AccountId=account_id, Instances=all_instances)
