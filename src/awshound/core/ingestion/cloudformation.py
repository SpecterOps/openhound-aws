"""CloudFormation stack data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import CloudFormationData

logger = logging.getLogger(__name__)


class CloudFormationCollector(BaseCollector):
    """Fetch or load CloudFormation stack metadata from AWS."""

    _service_name = "cloudformation"
    _supported_edge_categories = ["structural", "cloudformation"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> CloudFormationData:
        """Fetch CloudFormation stack metadata from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``ec2.describe_regions()`` to discover enabled regions, then
        paginates ``cloudformation.describe_stacks()`` in each region.
        Each stack is enriched with its resources via
        ``list_stack_resources()``.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            CloudFormationData with account ID and stack metadata across regions.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        default_region = session.region_name or "us-east-1"
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching CloudFormation stacks for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        region_names = self._discover_regions(session)

        all_stacks: list[dict[str, Any]] = []

        for region in region_names:
            cf_client = session.client("cloudformation", region_name=region)
            paginator = cf_client.get_paginator("describe_stacks")

            for page in paginator.paginate():
                for stack in page.get("Stacks", []):
                    stack["Region"] = region

                    # Stringify datetime fields for JSON serialization
                    for date_field in ("CreationTime", "LastUpdatedTime", "DeletionTime"):
                        if date_field in stack:
                            stack[date_field] = str(stack[date_field])

                    stack_name = stack.get("StackName", "")

                    # Enrich with stack resources
                    try:
                        resources: list[dict[str, Any]] = []
                        res_paginator = cf_client.get_paginator("list_stack_resources")
                        for res_page in res_paginator.paginate(StackName=stack_name):
                            for summary in res_page.get("StackResourceSummaries", []):
                                resources.append({
                                    "LogicalResourceId": summary.get("LogicalResourceId", ""),
                                    "PhysicalResourceId": summary.get("PhysicalResourceId", ""),
                                    "ResourceType": summary.get("ResourceType", ""),
                                    "ResourceStatus": summary.get("ResourceStatus", ""),
                                })
                        stack["Resources"] = resources
                    except Exception:
                        logger.debug(
                            "Could not fetch resources for stack %s in %s",
                            stack_name,
                            region,
                        )

                    all_stacks.append(stack)

        logger.info(
            "Fetched %d CloudFormation stacks across %d regions for account %s",
            len(all_stacks),
            len(region_names),
            account_id,
        )

        return CloudFormationData(AccountId=account_id, Region=default_region, Stacks=all_stacks)
