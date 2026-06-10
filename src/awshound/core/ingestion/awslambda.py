"""Lambda function data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import LambdaData

logger = logging.getLogger(__name__)


class LambdaCollector(BaseCollector):
    """Fetch or load Lambda function metadata from AWS."""

    _service_name = "lambda"
    _supported_edge_categories = ["structural", "lambda"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> LambdaData:
        """Fetch Lambda function metadata from AWS using boto3.

        Calls ``sts.get_caller_identity()`` to determine the account ID,
        ``ec2.describe_regions()`` to discover enabled regions, then
        paginates ``lambda.list_functions()`` in each region.  Each function
        is enriched with its resource-based policy (``get_policy``) and
        function URL configuration (``get_function_url_config``) when
        available.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            LambdaData with account ID and function metadata across regions.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        account_id = self._get_account_id(session)

        logger.info(
            "Fetching Lambda functions for account %s%s",
            account_id,
            f" (profile={profile_name})" if profile_name else "",
        )

        region_names = self._discover_regions(session)

        all_functions: list[dict[str, Any]] = []

        for region in region_names:
            lambda_client = session.client("lambda", region_name=region)
            paginator = lambda_client.get_paginator("list_functions")

            for page in paginator.paginate():
                for func in page.get("Functions", []):
                    func["Region"] = region

                    # Stringify datetime fields for JSON serialization
                    if "LastModified" in func:
                        func["LastModified"] = str(func["LastModified"])

                    func_arn = func.get("FunctionArn", "")

                    # Enrich with resource-based policy
                    try:
                        policy_response = lambda_client.get_policy(FunctionName=func_arn)
                        func["Policy"] = policy_response.get("Policy")
                    except lambda_client.exceptions.ResourceNotFoundException:
                        pass
                    except Exception:
                        logger.debug(
                            "Could not fetch policy for %s in %s",
                            func_arn,
                            region,
                        )

                    # Enrich with function URL config
                    try:
                        url_config = lambda_client.get_function_url_config(FunctionName=func_arn)
                        # Remove ResponseMetadata if present
                        url_config.pop("ResponseMetadata", None)
                        func["FunctionUrlConfig"] = url_config
                    except lambda_client.exceptions.ResourceNotFoundException:
                        pass
                    except Exception:
                        logger.debug(
                            "Could not fetch function URL config for %s in %s",
                            func_arn,
                            region,
                        )

                    all_functions.append(func)

        logger.info(
            "Fetched %d Lambda functions across %d regions for account %s",
            len(all_functions),
            len(region_names),
            account_id,
        )

        return LambdaData(AccountId=account_id, Functions=all_functions)
