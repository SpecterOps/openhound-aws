"""Per-service add/get/iter pass-throughs for AccountDataStore.

Each AWS service (Organizations, EC2, S3, KMS, SSM, Lambda,
CloudFormation, EKS) exposes a small set of ``add_X_data`` /
``get_X_data`` / ``iter_X_arns`` methods on :class:`AccountDataStore`.
The actual SQL lives in ``awshound.core.models._queries.<service>``;
the methods here are thin pass-throughs that exist on the public API
for backward compatibility and to centralize naming.

This module exists as a mixin so that ``account_data.py`` stays under
the 500-line project limit. Pure pass-throughs only — any caching,
locking, or non-trivial logic belongs in the main class.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from awshound.core.models._queries import awslambda as _lambda_queries
from awshound.core.models._queries import cloudformation as _cf_queries
from awshound.core.models._queries import ec2 as _ec2_queries
from awshound.core.models._queries import eks as _eks_queries
from awshound.core.models._queries import iam as _iam_queries
from awshound.core.models._queries import kms as _kms_queries
from awshound.core.models._queries import organizations as _org_queries
from awshound.core.models._queries import s3 as _s3_queries
from awshound.core.models._queries import ssm as _ssm_queries
from awshound.core.models.types import (
    CloudFormationData,
    EC2Data,
    EKSData,
    KMSData,
    LambdaData,
    OrganizationsData,
    S3Data,
    SSMData,
)

if TYPE_CHECKING:
    from awshound.core.models.s3_filter import S3FilterConfig


class ServiceDataMixin:
    """Mixin providing per-service add/get/iter methods.

    Intended for use only on :class:`AccountDataStore`. All methods
    delegate to the corresponding ``_queries.<service>`` module —
    state and locking live in the main class.
    """

    # ----- Organization data -------------------------------------------------

    def add_organization_data(self, org_data: OrganizationsData) -> None:
        """Store Organizations data and build per-account SCP/RCP mappings."""
        _org_queries.add_organization_data(self, org_data)

    def get_organization_data(self) -> OrganizationsData | None:
        """Return stored organization data, or ``None`` if not loaded."""
        return _org_queries.get_organization_data(self)

    def get_scp_policies(self, account_id: str | None = None) -> list[dict[str, Any]]:
        """Get SCP policies."""
        return _org_queries.get_scp_policies(self, account_id)

    def get_rcp_policies(self, account_id: str | None = None) -> list[dict[str, Any]]:
        """Get RCP policies."""
        return _org_queries.get_rcp_policies(self, account_id)

    def get_scp_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get ARNs of SCP policies."""
        return _org_queries.get_scp_policy_arns(self, account_id)

    def get_rcp_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get ARNs of RCP policies."""
        return _org_queries.get_rcp_policy_arns(self, account_id)

    # ----- EC2 data ----------------------------------------------------------

    def add_ec2_data(self, ec2_data: EC2Data) -> None:
        """Store EC2 instance data for an account."""
        _ec2_queries.add_ec2_data(self, ec2_data)

    def get_ec2_data(self, account_id: str) -> EC2Data | None:
        """Return stored EC2 data for an account, or ``None`` if not loaded."""
        return _ec2_queries.get_ec2_data(self, account_id)

    def get_instance_profile_to_role_mapping(
        self, account_id: str | None = None,
    ) -> dict[str, str]:
        """Get mapping of instance profile ARNs to their associated role ARNs."""
        return _iam_queries.get_instance_profile_to_role_mapping(self, account_id)

    def get_ec2_instance_arns(self, account_id: str | None = None) -> list[str]:
        """Get all EC2 instance ARNs."""
        return _ec2_queries.get_ec2_instance_arns(self, account_id)

    def iter_ec2_instance_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream EC2 instance ARNs."""
        return _ec2_queries.iter_ec2_instance_arns(self, account_id)

    def get_ec2_instance_volume_arns(
        self, account_id: str | None = None,
    ) -> dict[str, list[str]]:
        """Get mapping of EC2 instance ARNs to their EBS volume ARNs."""
        return _ec2_queries.get_ec2_instance_volume_arns(self, account_id)

    # ----- S3 data -----------------------------------------------------------

    def add_s3_data(
        self,
        s3_data: S3Data,
        s3_filter: S3FilterConfig | None = None,
    ) -> None:
        """Store S3 bucket data for an account."""
        _s3_queries.add_s3_data(self, s3_data, s3_filter)

    def get_s3_data(self, account_id: str) -> S3Data | None:
        """Return stored S3 data for an account, or ``None`` if not loaded."""
        return _s3_queries.get_s3_data(self, account_id)

    def get_s3_bucket_arns(self, account_id: str | None = None) -> list[str]:
        """Get all S3 bucket ARNs."""
        return _s3_queries.get_s3_bucket_arns(self, account_id)

    def iter_s3_bucket_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream S3 bucket ARNs."""
        return _s3_queries.iter_s3_bucket_arns(self, account_id)

    def get_s3_object_arns(self, account_id: str | None = None) -> list[str]:
        """Get all S3 object ARNs."""
        return _s3_queries.get_s3_object_arns(self, account_id)

    def iter_s3_object_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream S3 object ARNs across (potentially many) buckets via SQL."""
        return _s3_queries.iter_s3_object_arns(self, account_id)

    # ----- KMS data ----------------------------------------------------------

    def add_kms_data(self, kms_data: KMSData) -> None:
        """Store KMS key data for an account."""
        _kms_queries.add_kms_data(self, kms_data)

    def get_kms_data(self, account_id: str) -> KMSData | None:
        """Return stored KMS data for an account, or ``None`` if not loaded."""
        return _kms_queries.get_kms_data(self, account_id)

    def get_kms_key_arns(self, account_id: str | None = None) -> list[str]:
        """Get all KMS key ARNs."""
        return _kms_queries.get_kms_key_arns(self, account_id)

    def iter_kms_key_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream KMS key ARNs."""
        return _kms_queries.iter_kms_key_arns(self, account_id)

    # ----- SSM data ----------------------------------------------------------

    def add_ssm_data(self, ssm_data: SSMData) -> None:
        """Store SSM Parameter Store data for an account."""
        _ssm_queries.add_ssm_data(self, ssm_data)

    def get_ssm_data(self, account_id: str) -> SSMData | None:
        """Return stored SSM data for an account, or ``None`` if not loaded."""
        return _ssm_queries.get_ssm_data(self, account_id)

    def get_ssm_managed_instance_ids(self, account_id: str | None = None) -> set[str]:
        """Get instance IDs of SSM-managed instances."""
        return _ssm_queries.get_ssm_managed_instance_ids(self, account_id)

    def get_ssm_parameter_arns(self, account_id: str | None = None) -> list[str]:
        """Get all SSM parameter ARNs."""
        return _ssm_queries.get_ssm_parameter_arns(self, account_id)

    def iter_ssm_parameter_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream SSM parameter ARNs."""
        return _ssm_queries.iter_ssm_parameter_arns(self, account_id)

    # ----- Lambda data -------------------------------------------------------

    def add_lambda_data(self, lambda_data: LambdaData) -> None:
        """Store Lambda function data for an account."""
        _lambda_queries.add_lambda_data(self, lambda_data)

    def get_lambda_data(self, account_id: str) -> LambdaData | None:
        """Return stored Lambda data for an account, or ``None`` if not loaded."""
        return _lambda_queries.get_lambda_data(self, account_id)

    def get_lambda_function_arns(self, account_id: str | None = None) -> list[str]:
        """Get all Lambda function ARNs."""
        return _lambda_queries.get_lambda_function_arns(self, account_id)

    def iter_lambda_function_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream Lambda function ARNs."""
        return _lambda_queries.iter_lambda_function_arns(self, account_id)

    def get_lambda_resource_policies(
        self, account_id: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Get Lambda function resource policies mapped by function ARN."""
        return _lambda_queries.get_lambda_resource_policies(self, account_id)

    # ----- CloudFormation data -----------------------------------------------

    def add_cloudformation_data(self, cf_data: CloudFormationData) -> None:
        """Store CloudFormation stack data for an account."""
        _cf_queries.add_cloudformation_data(self, cf_data)

    def get_cloudformation_data(self, account_id: str) -> CloudFormationData | None:
        """Return stored CloudFormation data for an account, or ``None`` if not loaded."""
        return _cf_queries.get_cloudformation_data(self, account_id)

    def get_cloudformation_stack_arns(self, account_id: str | None = None) -> list[str]:
        """Get all CloudFormation stack ARNs."""
        return _cf_queries.get_cloudformation_stack_arns(self, account_id)

    def iter_cloudformation_stack_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream CloudFormation stack ARNs."""
        return _cf_queries.iter_cloudformation_stack_arns(self, account_id)

    def get_cloudformation_stack_resources(
        self, account_id: str | None = None,
    ) -> dict[str, list[str]]:
        """Get stack ARN to list of PhysicalResourceIds mapping."""
        return _cf_queries.get_cloudformation_stack_resources(self, account_id)

    # ----- EKS data ----------------------------------------------------------

    def add_eks_data(self, eks_data: EKSData) -> None:
        """Store EKS data for an account."""
        _eks_queries.add_eks_data(self, eks_data)

    def get_eks_data(self, account_id: str) -> EKSData | None:
        """Get EKS data for a specific account."""
        return _eks_queries.get_eks_data(self, account_id)

    def get_eks_cluster_arns(self, account_id: str | None = None) -> list[str]:
        """Return EKS cluster ARNs."""
        return _eks_queries.get_eks_cluster_arns(self, account_id)

    def iter_eks_cluster_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream EKS cluster ARNs."""
        return _eks_queries.iter_eks_cluster_arns(self, account_id)

    def get_eks_node_group_arns(self, account_id: str | None = None) -> list[str]:
        """Return EKS node group ARNs."""
        return _eks_queries.get_eks_node_group_arns(self, account_id)

    def iter_eks_node_group_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream EKS node group ARNs."""
        return _eks_queries.iter_eks_node_group_arns(self, account_id)

    def get_eks_cluster_oidc_issuers(self, account_id: str | None = None) -> dict[str, str]:
        """Return mapping of cluster ARN to OIDC issuer URL."""
        return _eks_queries.get_eks_cluster_oidc_issuers(self, account_id)

    def get_eks_cluster_node_group_map(
        self, account_id: str | None = None,
    ) -> dict[str, list[str]]:
        """Return mapping of cluster ARN to list of node group ARNs."""
        return _eks_queries.get_eks_cluster_node_group_map(self, account_id)

    def get_eks_node_group_role_map(
        self, account_id: str | None = None,
    ) -> dict[str, str]:
        """Return mapping of node group ARN to its IAM role ARN."""
        return _eks_queries.get_eks_node_group_role_map(self, account_id)

    def get_eks_pod_identity_associations(
        self, account_id: str | None = None,
    ) -> list[tuple[str, str]]:
        """Return EKS pod identity associations as (cluster_arn, role_arn) pairs."""
        return _eks_queries.get_eks_pod_identity_associations(self, account_id)
