"""Edge category definitions and selection helpers."""

from __future__ import annotations

from awshound.core.models.types import EdgeKind

# ---------------------------------------------------------------------------
# Structural edges – these describe the AWS resource hierarchy and
# relationships, not attack paths.
# ---------------------------------------------------------------------------

_STRUCTURAL: list[EdgeKind] = [
    EdgeKind.AWS_CONTAINS,
    EdgeKind.AWS_MEMBER_OF,
    EdgeKind.AWS_HAS_POLICY,
    EdgeKind.AWS_HAS_MEMBER,
    EdgeKind.AWS_HAS_SCP,
    EdgeKind.AWS_HAS_RCP,
    EdgeKind.AWS_ATTACHED_TO,
    EdgeKind.AWS_TRUSTS,
    EdgeKind.AWS_TRUSTED_BY,
    EdgeKind.AWS_TRUSTS_SAML_PROVIDER,
    EdgeKind.AWS_TRUSTS_OIDC_PROVIDER,
    EdgeKind.AWS_RUNS_AS,
]

_POLICY_MANIPULATION: list[EdgeKind] = [
    EdgeKind.AWS_CAN_SET_DEFAULT_POLICY_VERSION,
    EdgeKind.AWS_CAN_ATTACH_USER_POLICY,
    EdgeKind.AWS_CAN_ATTACH_GROUP_POLICY,
    EdgeKind.AWS_CAN_ATTACH_ROLE_POLICY,
    EdgeKind.AWS_CAN_DETACH_USER_POLICY,
    EdgeKind.AWS_CAN_DETACH_GROUP_POLICY,
    EdgeKind.AWS_CAN_DETACH_ROLE_POLICY,
    EdgeKind.AWS_CAN_PUT_USER_POLICY,
    EdgeKind.AWS_CAN_PUT_GROUP_POLICY,
    EdgeKind.AWS_CAN_PUT_ROLE_POLICY,
    EdgeKind.AWS_CAN_UPDATE_POLICY_AND_ASSUME_ADMIN_ROLE,
    EdgeKind.AWS_CAN_DELETE_USER_POLICY,
    EdgeKind.AWS_CAN_DELETE_GROUP_POLICY,
    EdgeKind.AWS_CAN_DELETE_ROLE_POLICY,
]

_PERMISSIONS_BOUNDARY: list[EdgeKind] = [
    EdgeKind.AWS_CAN_PUT_USER_PERMISSIONS_BOUNDARY,
    EdgeKind.AWS_CAN_PUT_ROLE_PERMISSIONS_BOUNDARY,
    EdgeKind.AWS_CAN_DELETE_USER_PERMISSIONS_BOUNDARY,
    EdgeKind.AWS_CAN_DELETE_ROLE_PERMISSIONS_BOUNDARY,
]

_GROUP_MEMBERSHIP: list[EdgeKind] = [
    EdgeKind.AWS_CAN_ADD_USER_TO_GROUP,
    EdgeKind.AWS_CAN_REMOVE_USER_FROM_GROUP,
    EdgeKind.AWS_CAN_CREATE_GROUP,
    EdgeKind.AWS_CAN_DELETE_GROUP,
    EdgeKind.AWS_CAN_CREATE_USER,
    EdgeKind.AWS_CAN_DELETE_USER,
]

_CREDENTIAL_MANIPULATION: list[EdgeKind] = [
    EdgeKind.AWS_CAN_CREATE_ACCESS_KEY,
    EdgeKind.AWS_CAN_DELETE_ACCESS_KEY,
    EdgeKind.AWS_CAN_UPDATE_ACCESS_KEY,
    EdgeKind.AWS_CAN_CREATE_LOGIN_PROFILE,
    EdgeKind.AWS_CAN_UPDATE_LOGIN_PROFILE,
    EdgeKind.AWS_CAN_DELETE_LOGIN_PROFILE,
    EdgeKind.AWS_CAN_CREATE_SERVICE_SPECIFIC_CREDENTIAL,
    EdgeKind.AWS_CAN_RESET_SERVICE_SPECIFIC_CREDENTIAL,
    EdgeKind.AWS_CAN_DELETE_SERVICE_SPECIFIC_CREDENTIAL,
    EdgeKind.AWS_CAN_UPLOAD_SSH_PUBLIC_KEY,
    EdgeKind.AWS_CAN_DELETE_SSH_PUBLIC_KEY,
    EdgeKind.AWS_CAN_UPDATE_SSH_PUBLIC_KEY,
]

_MFA: list[EdgeKind] = [
    EdgeKind.AWS_CAN_DEACTIVATE_MFA_DEVICE,
    EdgeKind.AWS_CAN_DELETE_VIRTUAL_MFA_DEVICE,
    EdgeKind.AWS_CAN_RESYNC_MFA_DEVICE,
    EdgeKind.AWS_CAN_ENABLE_MFA_DEVICE,
    EdgeKind.AWS_CAN_CREATE_VIRTUAL_MFA_DEVICE,
]

_ROLE_TRUST: list[EdgeKind] = [
    EdgeKind.AWS_CAN_UPDATE_ASSUME_ROLE_POLICY,
    EdgeKind.AWS_CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME,
    EdgeKind.AWS_CAN_CREATE_ROLE,
    EdgeKind.AWS_CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
    EdgeKind.AWS_CAN_CREATE_AND_PASS_ADMIN_ROLE,
    EdgeKind.AWS_CAN_DELETE_ROLE,
    EdgeKind.AWS_HAS_EXTERNAL_ROLE_TRUST,
]

_STS: list[EdgeKind] = [
    EdgeKind.AWS_CAN_ASSUME_ROLE,
    EdgeKind.AWS_CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE,
    EdgeKind.AWS_CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE,
    EdgeKind.AWS_CAN_ASSUME_ROLE_WITH_SAML,
    EdgeKind.AWS_CAN_ASSUME_ROLE_WITH_WEB_IDENTITY,
    EdgeKind.AWS_CAN_GET_FEDERATION_TOKEN,
    EdgeKind.AWS_CAN_GET_SESSION_TOKEN,
]

_FEDERATION: list[EdgeKind] = [
    EdgeKind.AWS_CAN_UPDATE_SAML_PROVIDER,
    EdgeKind.AWS_CAN_CREATE_SAML_PROVIDER,
    EdgeKind.AWS_CAN_DELETE_SAML_PROVIDER,
    EdgeKind.AWS_CAN_UPDATE_OIDC_PROVIDER_THUMBPRINT,
    EdgeKind.AWS_CAN_ADD_CLIENT_ID_TO_OIDC_PROVIDER,
    EdgeKind.AWS_CAN_REMOVE_CLIENT_ID_FROM_OIDC_PROVIDER,
    EdgeKind.AWS_CAN_CREATE_OIDC_PROVIDER,
    EdgeKind.AWS_CAN_DELETE_OIDC_PROVIDER,
]

_PASSROLE: list[EdgeKind] = [
    # The single traversable PassRole escalation edge, plus its non-traversable
    # per-service constituents (merged + suppressed by CanPassRoleToService).
    EdgeKind.AWS_CAN_PASS_ROLE_TO_SERVICE,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_EC2,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_EC2_ASSOCIATION,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_LAMBDA_UPDATE,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_CLOUDFORMATION_UPDATE,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_SSM_ASSOCIATION,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
]

_S3: list[EdgeKind] = [
    EdgeKind.AWS_CAN_DELETE_BUCKET,
    EdgeKind.AWS_CAN_DELETE_BUCKET_POLICY,
    EdgeKind.AWS_CAN_DELETE_OBJECT,
    EdgeKind.AWS_CAN_GET_BUCKET_ACL,
    EdgeKind.AWS_CAN_GET_BUCKET_POLICY,
    EdgeKind.AWS_CAN_GET_OBJECT,
    EdgeKind.AWS_CAN_GET_OBJECT_ACL,
    EdgeKind.AWS_CAN_LIST_ALL_MY_BUCKETS,
    EdgeKind.AWS_CAN_LIST_BUCKET,
    EdgeKind.AWS_CAN_PUT_ACCOUNT_PUBLIC_ACCESS_BLOCK,
    EdgeKind.AWS_CAN_PUT_BUCKET_ACL,
    EdgeKind.AWS_CAN_PUT_BUCKET_OWNERSHIP_CONTROLS,
    EdgeKind.AWS_CAN_PUT_BUCKET_POLICY,
    EdgeKind.AWS_CAN_PUT_BUCKET_PUBLIC_ACCESS_BLOCK,
    EdgeKind.AWS_CAN_PUT_OBJECT,
    EdgeKind.AWS_CAN_PUT_OBJECT_ACL,
    # S3 meta edges
    EdgeKind.AWS_S3_OBJECT_READ,
    EdgeKind.AWS_S3_OBJECT_WRITE,
    EdgeKind.AWS_S3_OBJECT_ALL,
    EdgeKind.AWS_S3_BUCKET_READ,
    EdgeKind.AWS_S3_BUCKET_WRITE,
    EdgeKind.AWS_S3_BUCKET_ALL,
]

_KMS: list[EdgeKind] = [
    EdgeKind.AWS_CAN_CREATE_KMS_GRANT,
    EdgeKind.AWS_CAN_DECRYPT_KMS_KEY,
    EdgeKind.AWS_CAN_DISABLE_KMS_KEY,
    EdgeKind.AWS_CAN_ENCRYPT_KMS_KEY,
    EdgeKind.AWS_CAN_GENERATE_KMS_DATA_KEY,
    EdgeKind.AWS_CAN_LIST_KMS_KEYS,
    EdgeKind.AWS_CAN_MODIFY_KMS_KEY_POLICY,
    EdgeKind.AWS_CAN_SCHEDULE_KMS_KEY_DELETION,
    EdgeKind.AWS_CAN_SELF_GRANT_KMS_OPS,
    # KMS meta edges
    EdgeKind.AWS_KMS_KEY_READ,
    EdgeKind.AWS_KMS_KEY_ALL,
]

_SSM: list[EdgeKind] = [
    EdgeKind.AWS_CAN_CREATE_SSM_ASSOCIATION,
    EdgeKind.AWS_CAN_GET_PARAMETER,
    EdgeKind.AWS_CAN_PUT_PARAMETER,
    EdgeKind.AWS_CAN_DELETE_PARAMETER,
    EdgeKind.AWS_SSM_CAN_SEND_COMMAND,
    EdgeKind.AWS_SSM_CAN_START_SESSION,
]

_LAMBDA: list[EdgeKind] = [
    EdgeKind.AWS_CAN_ADD_LAMBDA_PERMISSION,
    EdgeKind.AWS_CAN_CREATE_LAMBDA_EVENT_SOURCE,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_LAMBDA,
    EdgeKind.AWS_CAN_DELETE_LAMBDA_FUNCTION,
    EdgeKind.AWS_CAN_INVOKE_LAMBDA_FUNCTION,
    EdgeKind.AWS_CAN_REMOVE_LAMBDA_PERMISSION,
    EdgeKind.AWS_CAN_UPDATE_LAMBDA_CODE,
    EdgeKind.AWS_CAN_UPDATE_LAMBDA_CONFIGURATION,
    EdgeKind.AWS_CAN_UPDATE_LAMBDA_URL_CONFIG,
    EdgeKind.AWS_CAN_CREATE_AND_PASS_LAMBDA_ADMIN_ROLE,
    # Lambda meta edges
    EdgeKind.AWS_LAMBDA_FUNCTION_WRITE,
    EdgeKind.AWS_LAMBDA_FUNCTION_ALL,
]

_EC2: list[EdgeKind] = [
    EdgeKind.AWS_CAN_MODIFY_EC2_INSTANCE_ATTRIBUTE,
    EdgeKind.AWS_CAN_ASSOCIATE_IAM_INSTANCE_PROFILE,
    EdgeKind.AWS_CAN_REPLACE_IAM_INSTANCE_PROFILE_ASSOCIATION,
    EdgeKind.AWS_CAN_GET_PASSWORD_DATA,
    EdgeKind.AWS_EC2_CAN_VOLUME_SWAP,
    EdgeKind.AWS_CAN_DISASSOCIATE_IAM_INSTANCE_PROFILE,
    EdgeKind.AWS_CAN_TERMINATE_INSTANCES,
    EdgeKind.AWS_CAN_CREATE_SNAPSHOT,
    EdgeKind.AWS_CAN_CREATE_IMAGE,
    EdgeKind.AWS_CAN_CREATE_AND_PASS_EC2_ADMIN_ROLE,
]

_CLOUDFORMATION: list[EdgeKind] = [
    EdgeKind.AWS_CAN_UPDATE_CLOUDFORMATION_STACK,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_CLOUDFORMATION,
    EdgeKind.AWS_CAN_CREATE_AND_PASS_CLOUDFORMATION_ADMIN_ROLE,
]

_EKS: list[EdgeKind] = [
    EdgeKind.AWS_CLUSTER_HAS_NODE_GROUP,
    EdgeKind.AWS_NODE_GROUP_HAS_ROLE,
    EdgeKind.AWS_CAN_ASSUME_ROLE_VIA_IRSA,
    EdgeKind.AWS_CAN_ASSUME_ROLE_VIA_POD_IDENTITY,
    EdgeKind.AWS_CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY,
    EdgeKind.AWS_CAN_PASS_ROLE_VIA_EKS_NODE_GROUP,
    EdgeKind.AWS_CAN_CREATE_AND_PASS_EKS_NODE_GROUP_ADMIN_ROLE,
    EdgeKind.AWS_CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
]

# ---------------------------------------------------------------------------
# Directory-based categories (match codebase structure)
# ---------------------------------------------------------------------------

# iam_manipulation/ directory combines policy manipulation, permissions boundary,
# and group membership edges
_IAM_MANIPULATION: list[EdgeKind] = (
    _POLICY_MANIPULATION
    + _PERMISSIONS_BOUNDARY
    + _GROUP_MEMBERSHIP
)

# credential/ directory combines credential manipulation and MFA edges
_CREDENTIAL: list[EdgeKind] = (
    _CREDENTIAL_MANIPULATION
    + _MFA
)

# role_trust_and_federation/ directory combines role trust, STS, federation,
# and PassRole edges
_ROLE_TRUST_AND_FEDERATION: list[EdgeKind] = (
    _ROLE_TRUST
    + _STS
    + _FEDERATION
    + _PASSROLE
)

# "attack" = every non-structural edge
_ATTACK: list[EdgeKind] = (
    _IAM_MANIPULATION
    + _CREDENTIAL
    + _ROLE_TRUST_AND_FEDERATION
    + _S3
    + _KMS
    + _SSM
    + _LAMBDA
    + _EC2
    + _CLOUDFORMATION
    + _EKS
)

_ALL: list[EdgeKind] = _STRUCTURAL + _ATTACK

# ---------------------------------------------------------------------------
# Public mapping
# ---------------------------------------------------------------------------

EDGE_CATEGORIES: dict[str, list[EdgeKind]] = {
    # Directory-based categories (primary)
    "structural": _STRUCTURAL,
    "iam_manipulation": _IAM_MANIPULATION,
    "credential": _CREDENTIAL,
    "role_trust_and_federation": _ROLE_TRUST_AND_FEDERATION,
    "s3": _S3,
    "kms": _KMS,
    "ssm": _SSM,
    "lambda": _LAMBDA,
    "ec2": _EC2,
    "cloudformation": _CLOUDFORMATION,
    "eks": _EKS,
    # Meta categories
    "attack": _ATTACK,
    "all": _ALL,
}


_PRIMARY_CATEGORIES = (
    "structural", "iam_manipulation", "credential", "role_trust_and_federation",
    "s3", "kms", "ssm", "lambda", "ec2", "cloudformation", "eks",
)


def get_categories_for_edge_kinds(edge_kinds: set[EdgeKind]) -> set[str]:
    """Return the primary category names that contain any of the given edge kinds.

    Only returns the eleven primary categories — meta-categories like ``"attack"``
    and ``"all"`` are excluded.

    Args:
        edge_kinds: A set of ``EdgeKind`` values to look up.

    Returns:
        Set of primary category name strings.
    """
    result: set[str] = set()
    for name in _PRIMARY_CATEGORIES:
        if edge_kinds & set(EDGE_CATEGORIES[name]):
            result.add(name)
    return result


def resolve_edge_selection(
    edges: list[str] | None,
    exclude_edges: list[str] | None,
) -> set[EdgeKind]:
    """Resolve ``--edges`` / ``--exclude-edges`` tokens into a set of EdgeKind values.

    Each token is either a category name (looked up in ``EDGE_CATEGORIES``) or
    a valid ``EdgeKind`` member value (e.g. ``"AWS_CAN_PASS_ROLE_VIA_EC2"``).

    Args:
        edges: Tokens from ``--edges``.  ``None`` means "all".
        exclude_edges: Tokens from ``--exclude-edges``.  ``None`` or empty
            means "exclude nothing".

    Returns:
        The resolved set of ``EdgeKind`` values.

    Raises:
        ValueError: If a token is neither a category name nor a valid
            ``EdgeKind`` value.
    """
    edge_values = {e.value for e in EdgeKind}

    def _resolve_tokens(tokens: list[str]) -> set[EdgeKind]:
        result: set[EdgeKind] = set()
        for token in tokens:
            if token in EDGE_CATEGORIES:
                result.update(EDGE_CATEGORIES[token])
            elif token in edge_values:
                result.add(EdgeKind(token))
            else:
                msg = (
                    f"Unknown edge token: {token!r}. "
                    f"Use --list-edges to see valid names."
                )
                raise ValueError(msg)
        return result

    # Start with all edges or the explicitly requested set.
    if edges is None:
        selected = set(EdgeKind)
    else:
        selected = _resolve_tokens(edges)

    # Subtract exclusions.
    if exclude_edges:
        selected -= _resolve_tokens(exclude_edges)

    return selected
