"""AWS data ingestion."""

from __future__ import annotations

import logging

from awshound.core.ingestion.awslambda import LambdaCollector
from awshound.core.ingestion.base import BaseCollector
from awshound.core.ingestion.cloudformation import CloudFormationCollector
from awshound.core.ingestion.ec2 import EC2Collector
from awshound.core.ingestion.eks import EKSCollector
from awshound.core.ingestion.iam import IAMCollector
from awshound.core.ingestion.kms import KMSCollector
from awshound.core.ingestion.organizations import OrganizationsCollector
from awshound.core.ingestion.s3 import S3Collector
from awshound.core.ingestion.ssm import SSMCollector

logger = logging.getLogger(__name__)

ALL_COLLECTORS: list[type[BaseCollector]] = [
    IAMCollector,
    OrganizationsCollector,
    EC2Collector,
    S3Collector,
    KMSCollector,
    SSMCollector,
    LambdaCollector,
    CloudFormationCollector,
    EKSCollector,
]

COLLECTOR_REGISTRY: dict[str, type[BaseCollector]] = {
    cls._service_name: cls for cls in ALL_COLLECTORS
}


def get_available_collector_names() -> list[str]:
    """Return sorted list of registered collector service names."""
    return sorted(COLLECTOR_REGISTRY.keys())


def resolve_collectors(
    requested_collectors: list[str] | None,
    edge_categories_needed: set[str] | None = None,
) -> list[type[BaseCollector]]:
    """Determine which collector classes to enable.

    Args:
        requested_collectors: Explicit collector names from ``--collectors``.
            ``None`` means all collectors (default).  An empty list means
            none explicitly requested, but auto-enable from edges.
        edge_categories_needed: Primary edge category names derived from
            the resolved edge selection.  Used for auto-enabling collectors
            whose ``supported_edge_categories`` overlap.

    Returns:
        List of collector classes to instantiate.

    Raises:
        ValueError: If a requested collector name is not in the registry.
    """
    if edge_categories_needed is None:
        edge_categories_needed = set()

    # Default: all collectors
    if requested_collectors is None:
        return list(ALL_COLLECTORS)

    # Validate explicit names
    selected: dict[str, type[BaseCollector]] = {}
    for name in requested_collectors:
        if name not in COLLECTOR_REGISTRY:
            available = ", ".join(get_available_collector_names())
            raise ValueError(
                f"Unknown collector: {name!r}. Available: {available}"
            )
        selected[name] = COLLECTOR_REGISTRY[name]

    # Auto-enable collectors needed by edge categories
    if edge_categories_needed:
        for cls in ALL_COLLECTORS:
            name = cls._service_name
            if name in selected:
                continue
            collector_cats = set(cls._supported_edge_categories)
            if collector_cats & edge_categories_needed:
                logger.warning(
                    "Auto-enabling collector %r (required by edge categories: %s)",
                    name,
                    ", ".join(sorted(collector_cats & edge_categories_needed)),
                )
                selected[name] = cls

    return list(selected.values())


__all__ = [
    "ALL_COLLECTORS",
    "COLLECTOR_REGISTRY",
    "BaseCollector",
    "CloudFormationCollector",
    "EC2Collector",
    "EKSCollector",
    "IAMCollector",
    "KMSCollector",
    "LambdaCollector",
    "OrganizationsCollector",
    "S3Collector",
    "SSMCollector",
    "get_available_collector_names",
    "resolve_collectors",
]
