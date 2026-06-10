"""IAM data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.account_data import _ARN_ACCOUNT_RE, _LIST_KEYS
from awshound.core.models.types import AuthDetailsData

logger = logging.getLogger(__name__)


class IAMCollector(BaseCollector):
    """Fetch or load AWS IAM get-account-authorization-details data."""

    _service_name = "iam"
    _supported_edge_categories = ["structural", "iam_manipulation", "credential", "role_trust_and_federation"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> AuthDetailsData:
        """Fetch auth details from AWS using boto3 with pagination.

        Calls ``iam.get_account_authorization_details`` and paginates
        through the full result set, merging every page into a single
        :class:`AuthDetailsData`.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key
                (required when *access_key_id* is provided).
            session_token: Optional session token for temporary credentials.
            **kwargs: Additional keyword arguments (reserved for future use).

        Returns:
            Combined auth details data for the account.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        iam = session.client("iam")

        logger.info("Fetching account authorization details%s", f" (profile={profile_name})" if profile_name else "")

        paginator = iam.get_paginator("get_account_authorization_details")
        merged: AuthDetailsData = {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
        }

        for page in paginator.paginate():
            for key in _LIST_KEYS:
                merged[key].extend(page.get(key, []))  # type: ignore[literal-required]

        logger.info(
            "Fetched %d users, %d groups, %d roles, %d policies",
            len(merged["UserDetailList"]),
            len(merged["GroupDetailList"]),
            len(merged["RoleDetailList"]),
            len(merged["Policies"]),
        )

        return merged

    @staticmethod
    def extract_account_id(auth_details: AuthDetailsData) -> str:
        """Extract AWS account ID from ARNs present in the auth details.

        Scans users, groups, roles, and policies for the first ARN
        containing a 12-digit account ID.

        Args:
            auth_details: Parsed auth details data.

        Returns:
            The 12-digit AWS account ID.

        Raises:
            ValueError: If no ARN with an account ID is found.
        """
        for key in _LIST_KEYS:
            for entry in auth_details.get(key, []):  # type: ignore[literal-required]
                arn = entry.get("Arn", "")
                match = _ARN_ACCOUNT_RE.search(arn)
                if match:
                    return match.group(1)

        raise ValueError("No ARN with an account ID found in auth details.")
