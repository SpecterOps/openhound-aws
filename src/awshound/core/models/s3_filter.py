"""S3 filter configuration for controlling which buckets and objects enter the graph."""

from __future__ import annotations

import fnmatch
import json
import logging
from pathlib import Path
from typing import Any

from awshound.core.models.types import S3Data

logger = logging.getLogger(__name__)


class S3FilterConfig:
    """Filter configuration that controls which S3 buckets and objects are included in the graph.

    Supports first-match-wins rule evaluation with glob, contains, startswith,
    endswith, and exact match types.
    """

    def __init__(
        self,
        *,
        default: str = "exclude",
        max_objects_per_bucket: int | None = None,
        rules: list[dict[str, Any]] | None = None,
    ) -> None:
        if default not in ("include", "exclude"):
            raise ValueError(f"default must be 'include' or 'exclude', got {default!r}")
        self._default = default
        self._max_objects_per_bucket = max_objects_per_bucket
        self._rules = rules or []

    @classmethod
    def from_file(cls, path: Path) -> S3FilterConfig:
        """Load and validate an S3 filter config from a JSON file."""
        with open(path) as f:
            raw = json.load(f)

        if not isinstance(raw, dict):
            raise ValueError(f"S3 filter config must be a JSON object, got {type(raw).__name__}")

        version = raw.get("version")
        if version != 1:
            raise ValueError(f"Unsupported S3 filter config version: {version} (expected 1)")

        default = raw.get("default", "exclude")
        max_objects = raw.get("max_objects_per_bucket")
        rules = raw.get("rules", [])

        if not isinstance(rules, list):
            raise ValueError("'rules' must be a list")

        # Validate each rule
        for i, rule in enumerate(rules):
            _validate_rule(rule, i)

        if max_objects is not None and (not isinstance(max_objects, int) or max_objects < 0):
            raise ValueError(f"'max_objects_per_bucket' must be a non-negative integer, got {max_objects!r}")

        return cls(default=default, max_objects_per_bucket=max_objects, rules=rules)

    @classmethod
    def passthrough(cls) -> S3FilterConfig:
        """Return a no-op filter that includes everything."""
        return cls(default="include", rules=[])

    def should_include_bucket(self, bucket_name: str) -> bool:
        """Evaluate whether a bucket should be included."""
        return self._evaluate_rules("bucket", bucket_name)

    def should_include_object(self, bucket_name: str, object_key: str) -> bool:
        """Evaluate whether an object should be included.

        The bucket must separately pass ``should_include_bucket``.
        """
        return self._evaluate_rules("object", object_key)

    def filter_s3_data(self, s3_data: S3Data) -> S3Data:
        """Return a filtered copy of the S3 data with excluded buckets/objects removed."""
        filtered_buckets: list[dict[str, Any]] = []
        for bucket in s3_data.get("Buckets", []):
            bucket_name = bucket.get("Name", "")
            if not self.should_include_bucket(bucket_name):
                logger.debug("S3 filter: excluding bucket %s", bucket_name)
                continue

            # Filter objects within included buckets
            objects = bucket.get("Objects", [])
            filtered_objects = [
                obj for obj in objects
                if self.should_include_object(bucket_name, obj.get("Key", ""))
            ]
            filtered_bucket = dict(bucket)
            filtered_bucket["Objects"] = filtered_objects
            filtered_buckets.append(filtered_bucket)

        return S3Data(
            AccountId=s3_data.get("AccountId", ""),
            Buckets=filtered_buckets,
            AccountPublicAccessBlock=s3_data.get("AccountPublicAccessBlock", {}),
        )

    def effective_max_objects(self, cli_value: int) -> int:
        """Return the effective max objects per bucket.

        Config file value takes precedence over CLI value if set.
        """
        if self._max_objects_per_bucket is not None:
            return self._max_objects_per_bucket
        return cli_value

    def _evaluate_rules(self, target_type: str, value: str) -> bool:
        """Evaluate rules in order (first-match-wins) for the given target type and value."""
        for rule in self._rules:
            if rule["target"] != target_type:
                continue
            if _match_rule(rule["match"], target_type, value):
                return rule["action"] == "include"
        return self._default == "include"


def _validate_rule(rule: dict[str, Any], index: int) -> None:
    """Validate a single rule dict, raising ValueError on problems."""
    if not isinstance(rule, dict):
        raise ValueError(f"Rule {index} must be a dict")

    action = rule.get("action")
    if action not in ("include", "exclude"):
        raise ValueError(f"Rule {index}: 'action' must be 'include' or 'exclude', got {action!r}")

    target = rule.get("target")
    if target not in ("bucket", "object"):
        raise ValueError(f"Rule {index}: 'target' must be 'bucket' or 'object', got {target!r}")

    match = rule.get("match")
    if not isinstance(match, dict):
        raise ValueError(f"Rule {index}: 'match' must be a dict")

    # Determine expected key based on target
    if target == "bucket":
        expected_key = "name"
    else:
        expected_key = "key"

    if expected_key not in match:
        raise ValueError(f"Rule {index}: 'match' for target '{target}' must contain '{expected_key}'")

    matcher = match[expected_key]
    if not isinstance(matcher, dict) or len(matcher) != 1:
        raise ValueError(f"Rule {index}: match value must be a dict with exactly one operator")

    op = next(iter(matcher))
    valid_ops = ("glob", "contains", "startswith", "endswith", "exact")
    if op not in valid_ops:
        raise ValueError(f"Rule {index}: unknown match operator {op!r}, expected one of {valid_ops}")


def _match_rule(match: dict[str, Any], target_type: str, value: str) -> bool:
    """Check if a match clause matches the given value."""
    key = "name" if target_type == "bucket" else "key"
    matcher = match[key]
    op, pattern = next(iter(matcher.items()))

    if op == "glob":
        return fnmatch.fnmatch(value, pattern)
    elif op == "contains":
        return pattern in value
    elif op == "startswith":
        return value.startswith(pattern)
    elif op == "endswith":
        return value.endswith(pattern)
    elif op == "exact":
        return value == pattern
    return False
