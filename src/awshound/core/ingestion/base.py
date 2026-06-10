"""Abstract base class for data collectors."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import boto3

logger = logging.getLogger(__name__)


class BaseCollector(ABC):
    """Base class for all AWS data collectors.

    Each subclass is responsible for fetching or loading data for a
    specific AWS service (IAM, EC2, S3, etc.).

    Subclasses **must** set ``_service_name`` and ``_supported_edge_categories``
    as class-level attributes so the registry can read them without
    instantiation.
    """

    _service_name: str
    _supported_edge_categories: list[str]

    @abstractmethod
    def fetch(self, **kwargs: Any) -> Any:
        """Fetch data from AWS.

        Each subclass defines its own typed parameters
        (e.g. profile, credentials, region).

        Returns:
            Service-specific data structure.
        """
        ...

    @property
    def service_name(self) -> str:
        """Return the service identifier (e.g. ``"iam"``, ``"ec2"``)."""
        return self._service_name

    @property
    def supported_edge_categories(self) -> list[str]:
        """Edge category names this collector provides data for."""
        return self._supported_edge_categories

    def _build_session(
        self,
        profile: str | None = None,
        region: str | None = None,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
    ) -> boto3.Session:
        """Build a ``boto3.Session`` from optional credential parameters.

        Args:
            profile: Optional AWS CLI profile name.
            region: Optional AWS region name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.

        Returns:
            A configured ``boto3.Session``.
        """
        session_kwargs: dict[str, str] = {}
        if profile:
            session_kwargs["profile_name"] = profile
        if region:
            session_kwargs["region_name"] = region
        if access_key_id:
            session_kwargs["aws_access_key_id"] = access_key_id
        if secret_access_key:
            session_kwargs["aws_secret_access_key"] = secret_access_key
        if session_token:
            session_kwargs["aws_session_token"] = session_token
        return boto3.Session(**session_kwargs)

    @staticmethod
    def _discover_regions(session: boto3.Session) -> list[str]:
        """Discover enabled AWS regions via ``ec2.describe_regions()``.

        Args:
            session: An active ``boto3.Session``.

        Returns:
            List of region name strings.
        """
        ec2_client = session.client("ec2", region_name=session.region_name or "us-east-1")
        regions_response = ec2_client.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )
        return [r["RegionName"] for r in regions_response.get("Regions", [])]

    @staticmethod
    def _get_account_id(session: boto3.Session) -> str:
        """Get the AWS account ID for the active session.

        Args:
            session: An active ``boto3.Session``.

        Returns:
            The 12-digit AWS account ID string.
        """
        sts = session.client("sts")
        caller = sts.get_caller_identity()
        return caller["Account"]

    def load_from_file(self, path: Path) -> Any:
        """Load data from a single JSON file.

        Args:
            path: Path to the JSON file.

        Returns:
            Parsed JSON data.
        """
        logger.info("Loading %s data from %s", self.service_name, path)
        with open(path) as f:
            data = json.load(f)
        return data

    def load_from_directory(self, dir_path: Path) -> list[Any]:
        """Load all ``.json`` files from a directory.

        Args:
            dir_path: Directory containing JSON files.

        Returns:
            List of parsed data, one per file.
        """
        paths = sorted(dir_path.glob("*.json"))
        if not paths:
            logger.warning("No JSON files found in %s", dir_path)
        return [self.load_from_file(p) for p in paths]

    def load_many(self, paths: list[Path]) -> list[Any]:
        """Load multiple JSON files.

        Args:
            paths: List of file paths.

        Returns:
            List of parsed data, one per file.
        """
        return [self.load_from_file(p) for p in paths]

    def save_to_file(self, data: Any, path: Path) -> None:
        """Save data to a JSON file.

        Args:
            data: Data to save.
            path: Destination file path.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        logger.info("Saved %s data to %s", self.service_name, path)
