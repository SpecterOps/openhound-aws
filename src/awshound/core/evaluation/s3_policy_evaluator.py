"""S3-specific policy evaluation implementing AWS S3 access control model.

S3 uses a different access control model than standard IAM:
1. Multiple layers: IAM policies, bucket policies, ACLs, Block Public Access, Object Ownership
2. Union of allows: If EITHER IAM OR bucket policy allows (no deny), granted
3. Cross-account requires both: Bucket policy AND IAM policy must allow
4. Explicit denies always win across all layers
5. Different resource types: bucket-level vs object-level actions

Key differences from IAM evaluation:
- Bucket policies can grant cross-account access
- ACLs provide separate grant mechanism (legacy but still used)
- Block Public Access settings can override allows
- Object Ownership Controls can disable ACLs entirely (BucketOwnerEnforced)
- Cross-account needs coordination between both accounts

Tribal knowledge and edge cases:
- s3:ListBucket applies to bucket ARN (arn:aws:s3:::bucket), NOT bucket/*
- s3:GetObject applies to object ARNs (arn:aws:s3:::bucket/*), NOT bucket
- Bucket policy Principal: "*" grants public access unless BPA enabled
- ACL "AuthenticatedUsers" = ANY AWS account, not just your account users
- Cross-account via bucket policy doesn't need resource owner IAM perms
- NotResource in bucket policies can create unexpected allows
- Condition keys like s3:prefix work differently with wildcards
- BucketOwnerEnforced ownership controls disable ALL ACL functionality
- VPC endpoint policies add another evaluation layer (not implemented)
- Session policies for assumed roles further restrict access

References:
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-overview.html
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html
- https://aws.amazon.com/blogs/security/iam-policies-and-bucket-policies-and-acls-oh-my/
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awshound.core.evaluation._helpers import (
    extract_account_id as _extract_account_id_fn,
)

if TYPE_CHECKING:
    from awshound.core.evaluation.policy_evaluator import PolicyEvaluator

logger = logging.getLogger(__name__)


@dataclass
class S3BucketConfig:
    """Configuration and policies for an S3 bucket.

    Attributes:
        bucket_arn: The bucket's ARN (arn:aws:s3:::bucket-name)
        bucket_policy: The bucket's resource-based policy document
        acl: The bucket's Access Control List
        block_public_access: Block Public Access settings for this bucket
        ownership_controls: Object ownership setting (BucketOwnerEnforced,
                          BucketOwnerPreferred, or ObjectWriter)
        owner_account_id: AWS account ID that owns the bucket
    """

    bucket_arn: str
    bucket_policy: dict[str, Any] | None = None
    acl: dict[str, Any] | None = None
    block_public_access: dict[str, Any] | None = None
    ownership_controls: str | None = None
    owner_account_id: str | None = None


@dataclass(frozen=True)
class S3AccessCheckResult:
    """Result of S3 access evaluation across all control mechanisms.

    Attributes:
        allowed: Whether access is ultimately allowed
        iam_allowed: Whether IAM policies allow the action
        bucket_policy_allowed: Whether bucket policy allows the action
        acl_allowed: Whether ACLs allow the action
        denied: Whether there's an explicit deny
        deny_source: Source of the deny (iam, bucket_policy, scp, etc.)
        allow_sources: List of sources that granted allow
        conditions: Any conditions attached to the allows
        has_conditions: Whether conditions are present
        requires_bucket_policy: For cross-account, whether bucket policy is needed
    """
    allowed: bool
    iam_allowed: bool = False
    bucket_policy_allowed: bool = False
    acl_allowed: bool = False
    denied: bool = False
    deny_source: str = ""
    allow_sources: list[str] = field(default_factory=list)
    conditions: list[dict[str, Any]] = field(default_factory=list)
    has_conditions: bool = False
    requires_bucket_policy: bool = False


def _parse_s3_arn(arn: str) -> tuple[str | None, str | None]:
    """Parse an S3 ARN into bucket name and object key.

    Args:
        arn: S3 ARN like "arn:aws:s3:::bucket" or "arn:aws:s3:::bucket/key/path"

    Returns:
        Tuple of (bucket_name, object_key). object_key is None for bucket ARNs.
    """
    if not arn.startswith("arn:aws:s3:::"):
        return None, None

    resource_part = arn[13:]  # Remove "arn:aws:s3:::"
    if not resource_part:
        return None, None

    if "/" in resource_part:
        bucket, key = resource_part.split("/", 1)
        return bucket, key
    else:
        return resource_part, None


class S3PolicyEvaluator:
    """Evaluate S3 access control across IAM policies, bucket policies, and ACLs.

    Implements the complete S3 access evaluation model:
    1. Check for explicit denies (always win)
    2. Check for allows from IAM policies
    3. Check for allows from bucket policies
    4. Check for allows from ACLs
    5. Apply cross-account rules (need both IAM and bucket policy)
    6. Handle Block Public Access settings
    """

    def __init__(
        self,
        iam_evaluator: PolicyEvaluator,
        bucket_configs: dict[str, S3BucketConfig] | None = None,
        bucket_policies: dict[str, dict[str, Any]] | None = None,
        bucket_acls: dict[str, dict[str, Any]] | None = None,
        block_public_access: dict[str, dict[str, Any]] | None = None,
        account_public_access_blocks: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Initialize S3 policy evaluator.

        Args:
            iam_evaluator: Standard IAM PolicyEvaluator for IAM policy checks
            bucket_configs: Dict mapping bucket ARNs to S3BucketConfig objects (preferred)
            bucket_policies: (Deprecated) Dict mapping bucket ARNs to their bucket policy documents
            bucket_acls: (Deprecated) Dict mapping bucket/object ARNs to their ACL grants
            block_public_access: (Deprecated) Dict mapping bucket ARNs to Block Public Access settings
            account_public_access_blocks: Dict mapping account IDs to account-level BPA settings

        Note:
            Either use bucket_configs (preferred) OR the individual deprecated parameters.
            If bucket_configs is provided, the deprecated parameters are ignored.
        """
        self._iam_evaluator = iam_evaluator
        self._account_public_access_blocks: dict[str, dict[str, Any]] = account_public_access_blocks or {}

        # Use bucket_configs if provided, otherwise construct from deprecated parameters
        if bucket_configs is not None:
            self._bucket_configs = bucket_configs
        else:
            # Backward compatibility: construct bucket_configs from old parameters
            self._bucket_configs = {}
            all_bucket_arns: set[str] = set()

            if bucket_policies:
                all_bucket_arns.update(bucket_policies.keys())
            if bucket_acls:
                # ACLs can be for buckets or objects, only take bucket ARNs
                all_bucket_arns.update(
                    arn for arn in bucket_acls if "/*" not in arn and "/" not in arn.split(":::")[-1]
                )
            if block_public_access:
                all_bucket_arns.update(block_public_access.keys())

            for bucket_arn in all_bucket_arns:
                config = S3BucketConfig(
                    bucket_arn=bucket_arn,
                    bucket_policy=bucket_policies.get(bucket_arn) if bucket_policies else None,
                    acl=bucket_acls.get(bucket_arn) if bucket_acls else None,
                    block_public_access=block_public_access.get(bucket_arn) if block_public_access else None,
                    ownership_controls=None,
                    owner_account_id=(
                        bucket_policies.get(bucket_arn, {}).get("_owner_account")
                        if bucket_policies and bucket_arn in bucket_policies
                        else None
                    ),
                )
                self._bucket_configs[bucket_arn] = config

            # Keep object-level ACLs separate for backward compatibility
            self._object_acls = (
                {arn: acl for arn, acl in bucket_acls.items() if "/*" in arn or "/" in arn.split(":::")[-1]}
                if bucket_acls
                else {}
            )

    def can_perform_s3_action(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> S3AccessCheckResult:
        """Check if a principal can perform an S3 action on a resource.

        Implements the full S3 evaluation logic:
        1. Explicit deny from any source = access denied
        2. For same-account: Allow from IAM policy OR bucket policy OR ACL = access allowed
        3. For cross-account: Allow from IAM policy AND bucket policy = access allowed
        4. Check Block Public Access settings

        Args:
            principal_arn: ARN of the IAM principal (user/role)
            action: S3 action (e.g., "s3:ListBucket", "s3:GetObject")
            resource_arn: ARN of the S3 resource (bucket or object)

        Returns:
            S3AccessCheckResult with detailed evaluation results
        """
        bucket_name, _object_key = _parse_s3_arn(resource_arn)
        if bucket_name is None:
            return S3AccessCheckResult(allowed=False)

        # Construct bucket ARN for bucket policy lookup
        bucket_arn = f"arn:aws:s3:::{bucket_name}"

        # Determine if this is cross-account access
        principal_account = _extract_account_id_fn(principal_arn)
        bucket_account = self._infer_bucket_account(bucket_arn)
        is_cross_account = (
            principal_account is not None
            and bucket_account is not None
            and principal_account != bucket_account
        )

        # Step 1: Check for explicit denies (IAM policies)
        iam_result = self._check_iam_policies(principal_arn, action, resource_arn)
        if iam_result["denied"]:
            return S3AccessCheckResult(
                allowed=False,
                denied=True,
                deny_source="iam_policy",
            )

        # Step 2: Check for explicit denies (bucket policies)
        bucket_policy_result = self._check_bucket_policy(
            principal_arn, action, resource_arn, bucket_arn, bucket_account
        )
        if bucket_policy_result["denied"]:
            return S3AccessCheckResult(
                allowed=False,
                denied=True,
                deny_source="bucket_policy",
            )

        # Step 3: Check Block Public Access (acts as implicit deny for public access)
        if self._is_blocked_by_public_access(bucket_arn, action, principal_arn):
            return S3AccessCheckResult(
                allowed=False,
                denied=True,
                deny_source="block_public_access",
            )

        # Step 4: Check for allows
        iam_allowed = iam_result["allowed"]
        bucket_policy_allowed = bucket_policy_result["allowed"]
        acl_allowed = self._check_acl(principal_arn, action, resource_arn, bucket_arn)

        # Step 5: Apply S3 access rules
        allow_sources = []
        conditions = []

        if is_cross_account:
            # Cross-account: BOTH IAM policy AND bucket policy must allow
            # (ACLs can also grant access independently)
            if iam_allowed and bucket_policy_allowed:
                allowed = True
                allow_sources.append("iam_policy")
                allow_sources.append("bucket_policy")
                conditions.extend(iam_result.get("conditions", []))
                conditions.extend(bucket_policy_result.get("conditions", []))
            elif acl_allowed:
                # ACLs can grant access even without IAM policy
                allowed = True
                allow_sources.append("acl")
            else:
                allowed = False
        else:
            # Same-account: IAM policy OR bucket policy OR ACL can grant access
            if iam_allowed:
                allowed = True
                allow_sources.append("iam_policy")
                conditions.extend(iam_result.get("conditions", []))
            if bucket_policy_allowed:
                allowed = True
                allow_sources.append("bucket_policy")
                conditions.extend(bucket_policy_result.get("conditions", []))
            if acl_allowed:
                allowed = True
                allow_sources.append("acl")

            allowed = iam_allowed or bucket_policy_allowed or acl_allowed

        return S3AccessCheckResult(
            allowed=allowed,
            iam_allowed=iam_allowed,
            bucket_policy_allowed=bucket_policy_allowed,
            acl_allowed=acl_allowed,
            allow_sources=allow_sources,
            conditions=conditions,
            has_conditions=len(conditions) > 0,
            requires_bucket_policy=is_cross_account and not acl_allowed,
        )

    def _check_iam_policies(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> dict[str, Any]:
        """Check IAM policies using the standard IAM evaluator.

        Args:
            principal_arn: ARN of the IAM principal
            action: S3 action to check
            resource_arn: S3 resource ARN

        Returns:
            Dict with 'allowed', 'denied', 'conditions', 'allow_sources'
        """
        result = self._iam_evaluator.can_perform_action(
            principal_arn, action, resource_arn
        )

        return {
            "allowed": result.allowed,
            "denied": result.denied,
            "conditions": result.conditions,
            "allow_sources": result.allow_sources,
        }

    def _check_bucket_policy(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
        bucket_arn: str,
        bucket_account: str | None,
    ) -> dict[str, Any]:
        """Check bucket policy for allows and denies.

        Body lives in :mod:`_s3_bucket_policy` so this class stays
        under the 500-line ceiling.
        """
        from awshound.core.evaluation._s3_bucket_policy import check_bucket_policy
        return check_bucket_policy(
            self, principal_arn, action, resource_arn, bucket_arn, bucket_account,
        )

    def _check_acl(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
        bucket_arn: str,
    ) -> bool:
        """Check S3 ACLs for grants.

        Body lives in :mod:`_s3_acl`. ACL evaluation is disabled
        entirely when the bucket has ``BucketOwnerEnforced`` ownership.
        """
        from awshound.core.evaluation._s3_acl import check_acl
        return check_acl(self, principal_arn, action, resource_arn, bucket_arn)

    def _is_blocked_by_public_access(
        self,
        bucket_arn: str,
        action: str,
        principal_arn: str,
    ) -> bool:
        """Check if Block Public Access settings block this request.

        RestrictPublicBuckets blocks cross-account access to buckets that have
        a public policy (any statement with Principal: "*"). Same-account and
        AWS service principals are exempt.

        Args:
            bucket_arn: Bucket ARN
            action: S3 action
            principal_arn: ARN of the principal

        Returns:
            True if blocked by public access settings
        """
        config = self._bucket_configs.get(bucket_arn)
        if not config:
            return False

        settings = self._get_effective_bpa(bucket_arn)

        # RestrictPublicBuckets: block cross-account IAM principals on public-policy buckets
        if settings.get("RestrictPublicBuckets", False):
            if self._has_public_policy(config):
                principal_account = _extract_account_id_fn(principal_arn)
                if principal_account and config.owner_account_id and principal_account != config.owner_account_id:
                    return True

        return False

    def _get_effective_bpa(self, bucket_arn: str) -> dict[str, bool]:
        """Get effective Block Public Access settings by merging account and bucket level.

        Account-level and bucket-level settings are combined using boolean OR
        (most restrictive wins).

        Args:
            bucket_arn: Bucket ARN

        Returns:
            Dict with BPA settings (BlockPublicAcls, IgnorePublicAcls, etc.)
        """
        config = self._bucket_configs.get(bucket_arn)
        bucket_bpa = config.block_public_access or {} if config else {}
        account_bpa = (
            self._account_public_access_blocks.get(config.owner_account_id, {})
            if config and config.owner_account_id
            else {}
        )
        return {
            key: bucket_bpa.get(key, False) or account_bpa.get(key, False)
            for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        }

    @staticmethod
    def _has_public_policy(config: S3BucketConfig) -> bool:
        """Check if a bucket has a public policy (any statement with Principal: "*").

        Args:
            config: S3BucketConfig for the bucket

        Returns:
            True if the bucket policy contains a public allow statement
        """
        if not config.bucket_policy:
            return False

        policy_doc = config.bucket_policy
        if isinstance(policy_doc, str):
            try:
                policy_doc = json.loads(policy_doc)
            except json.JSONDecodeError:
                return False

        for statement in policy_doc.get("Statement", []):
            if statement.get("Effect") == "Allow":
                principal = statement.get("Principal")
                if principal == "*":
                    return True
                if isinstance(principal, dict):
                    aws = principal.get("AWS", [])
                    if aws == "*":
                        return True
                    if isinstance(aws, list) and "*" in aws:
                        return True
        return False

    @staticmethod
    def _extract_account_id(arn: str) -> str | None:
        """Extract AWS account ID from an ARN.

        Delegates to ``_helpers.extract_account_id`` which validates that
        the account segment is exactly 12 digits.

        Args:
            arn: AWS ARN

        Returns:
            12-digit account ID or None
        """
        return _extract_account_id_fn(arn)

    def _infer_bucket_account(self, bucket_arn: str) -> str | None:
        """Infer the bucket owner account from context.

        In a real implementation, this would look up the bucket ownership.
        For now, we'll use the account from the store if available.

        Args:
            bucket_arn: Bucket ARN

        Returns:
            Account ID or None
        """
        # Get bucket config
        config = self._bucket_configs.get(bucket_arn)
        if not config:
            return None

        # Check if owner_account_id is set in config
        if config.owner_account_id:
            return config.owner_account_id

        # Try to extract from bucket policy metadata
        if config.bucket_policy and isinstance(config.bucket_policy, dict):
            owner_account = config.bucket_policy.get("_owner_account")
            if isinstance(owner_account, str):
                return owner_account

        # Try to extract from ACL metadata
        if config.acl and isinstance(config.acl, dict):
            # Would need to map canonical user ID to account ID
            # This is a placeholder
            pass

        # If we can't determine, assume same account as the IAM evaluator's store
        # This is a simplification
        return None

    def _get_canonical_user_id(self, account_id: str | None) -> str | None:
        """Get canonical user ID for an account.

        .. todo::
            This is a placeholder that always returns None. To support ACL
            CanonicalUser grant matching, implement a mapping from AWS
            account IDs to S3 canonical user IDs. This mapping requires
            calling ``s3:ListBuckets`` (which returns the caller's
            canonical ID) or storing it from the bucket ACL ``Owner.ID``
            field during ingestion.

            Until this is implemented, the ``CanonicalUser`` grantee
            check in ``_check_acl`` is effectively dead code -- it will
            never match because ``canonical_user_id`` is always None.

        Args:
            account_id: AWS account ID

        Returns:
            Canonical user ID or None (always None in current implementation)
        """
        return None
