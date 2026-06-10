"""S3 ACL evaluation, extracted from :mod:`s3_policy_evaluator`.

ACLs are the legacy S3 grant mechanism. They are disabled entirely
when a bucket has ``BucketOwnerEnforced`` ownership controls; for
other ownership settings they participate alongside bucket policies
and IAM in the union-of-allows path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from awshound.core.evaluation._helpers import (
    extract_account_id as _extract_account_id_fn,
)

if TYPE_CHECKING:
    from awshound.core.evaluation.s3_policy_evaluator import S3PolicyEvaluator


# Mapping of S3 actions to the ACL permission level that grants them.
# ``FULL_CONTROL`` grants are checked as a superset of every level.
_ACTION_TO_ACL_PERMISSION: dict[str, str] = {
    "s3:ListBucket": "READ",
    "s3:GetObject": "READ",
    "s3:PutObject": "WRITE",
    "s3:GetBucketAcl": "READ_ACP",
    "s3:GetObjectAcl": "READ_ACP",
    "s3:PutBucketAcl": "WRITE_ACP",
    "s3:PutObjectAcl": "WRITE_ACP",
}


def check_acl(
    evaluator: S3PolicyEvaluator,
    principal_arn: str,
    action: str,
    resource_arn: str,
    bucket_arn: str,
) -> bool:
    """Return whether the bucket/object ACL grants *action* to *principal_arn*.

    Returns False when:
      * The bucket has ``BucketOwnerEnforced`` ownership (ACLs are off).
      * No ACL exists for the bucket / object.
      * The action does not map to an ACL permission level.
      * No matching grant exists (``CanonicalUser`` for the principal,
        or ``AllUsers``/``AuthenticatedUsers`` when not suppressed by
        ``IgnorePublicAcls``).
    """
    config = evaluator._bucket_configs.get(bucket_arn)
    if config and config.ownership_controls == "BucketOwnerEnforced":
        return False

    acl = None
    if hasattr(evaluator, "_object_acls"):
        acl = evaluator._object_acls.get(resource_arn)  # type: ignore[attr-defined]
    if not acl and config:
        acl = config.acl
    if not acl:
        return False

    required_permission = _ACTION_TO_ACL_PERMISSION.get(action)
    if not required_permission:
        return False

    ignore_public_acls = evaluator._get_effective_bpa(bucket_arn).get(
        "IgnorePublicAcls", False,
    )

    principal_account = _extract_account_id_fn(principal_arn)
    canonical_user_id = evaluator._get_canonical_user_id(principal_account)

    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee", {})
        permission = grant.get("Permission")
        if grantee.get("Type") == "CanonicalUser":
            if (
                grantee.get("ID") == canonical_user_id
                and permission in (required_permission, "FULL_CONTROL")
            ):
                return True
        elif grantee.get("Type") == "Group":
            uri = grantee.get("URI", "")
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                if ignore_public_acls:
                    continue
                if permission in (required_permission, "FULL_CONTROL"):
                    return True

    return False
