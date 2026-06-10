"""Condition-key resolver against ``PolicyVariableContext``.

Maps ``aws:*`` keys to one of three states:

- ``PRESENT`` with one or more concrete values (atom dispatches normally).
- ``ABSENT``: we have the relevant data and the key is genuinely missing
  (atom called with ``None`` -> typically FALSE; IfExists wrapper returns
  TRUE).
- ``UNKNOWN``: we lack the data needed to resolve, or the key is in the
  AWS-runtime-only bucket (SourceIp, MFA, CurrentTime, etc.). Callers
  short-circuit on this — atom is not invoked.

Unrecognized keys (including OIDC ``*:sub`` / ``*:aud``) return UNKNOWN
so attacker bias takes over downstream.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from awshound.core.evaluation.policy_variables import PolicyVariableContext


class KeyState(enum.Enum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class KeyResolution:
    state: KeyState
    values: tuple[str, ...] = field(default_factory=tuple)


# Keys that are pure request-time / cross-service context. AWSHound is a
# static analyzer, so these are always UNKNOWN. Attack-path bias drops
# UNKNOWN denies and retains UNKNOWN allows as conditional.
_RUNTIME_ONLY_KEYS = frozenset(
    {
        "aws:sourceip",
        "aws:vpcsourceip",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:currenttime",
        "aws:epochtime",
        "aws:tokenissuetime",
        "aws:multifactorauthage",
        "aws:multifactorauthpresent",
        "aws:secretmaterialage",
        "aws:secretsmanagerusage",
        "aws:securetransport",
        "aws:useragent",
        "aws:referer",
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
        "aws:sourceidentity",
        "aws:viaawsservice",
        "aws:calledvia",
        "aws:calledviafirst",
        "aws:calledvialast",
        "aws:calledviachain",
        "aws:tagkeys",
        "aws:transitivetagkeys",
        "aws:principalservicename",
        "aws:principalservicenameslist",
        "aws:requestedregion",  # often present in values, but treat absent as UNKNOWN
        "aws:ec2instancesourceprivateipv4",
        "aws:ec2instancesourcevpc",
    }
)

# Keys backed by per-principal metadata that requires the principal to
# be in the store. Absent + principal_known=False -> UNKNOWN.
_PRINCIPAL_METADATA_KEYS = frozenset(
    {
        "aws:userid",
        "aws:username",
        "aws:principaltype",
    }
)

# Keys backed by org-tree data.
_ORG_KEYS = frozenset(
    {
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:resourceorgid",
        "aws:resourceorgpaths",
    }
)


def resolve_key(key: str, context: PolicyVariableContext) -> KeyResolution:
    """Resolve a condition key against a request context.

    Returns the resolution state and any concrete value(s).
    """
    key_lower = key.lower()

    # Tag prefixes are handled before flat-key lookups because they need
    # to be classified as principal-metadata vs resource-metadata for
    # the *_known flag dispatch.
    if key_lower.startswith("aws:principaltag/"):
        return _resolve_principal_tag(key, key_lower, context)

    if key_lower.startswith("aws:resourcetag/"):
        return _resolve_resource_tag(key, key_lower, context)

    if key_lower.startswith("aws:requesttag/"):
        return KeyResolution(KeyState.UNKNOWN)

    if key_lower in _RUNTIME_ONLY_KEYS:
        return KeyResolution(KeyState.UNKNOWN)

    if key_lower == "aws:principalarn":
        return _resolve_principal_arn(context)

    if key_lower == "aws:userid":
        return _resolve_userid(context)

    if key_lower in _ORG_KEYS:
        return _resolve_org_key(key_lower, context)

    if key_lower in _PRINCIPAL_METADATA_KEYS:
        return _resolve_principal_metadata(key_lower, context)

    # aws:PrincipalAccount and aws:ResourceAccount are ARN-derived in
    # the variable context — always populated by get_policy_variable_context
    # when the ARN is well-formed.
    if key_lower in {"aws:principalaccount", "aws:resourceaccount"}:
        value = context.values.get(key_lower)
        if value is not None:
            return KeyResolution(KeyState.PRESENT, (value,))
        # Account couldn't be parsed — extremely rare. Treat as UNKNOWN.
        return KeyResolution(KeyState.UNKNOWN)

    # Generic aws:* key lookup against the flat values dict.
    if key_lower.startswith("aws:"):
        value = context.values.get(key_lower)
        if value is not None:
            return KeyResolution(KeyState.PRESENT, (value,))
        return KeyResolution(KeyState.UNKNOWN)

    # Anything outside the aws: namespace (OIDC, SAML, service-specific
    # keys, custom). General resolver doesn't know how to interpret
    # these.
    return KeyResolution(KeyState.UNKNOWN)


def _resolve_principal_tag(
    key: str, key_lower: str, context: PolicyVariableContext,
) -> KeyResolution:
    # Flag-first: if we don't have the principal in the store, we can't
    # trust the tag dict regardless of its contents.
    if not context.principal_known:
        return KeyResolution(KeyState.UNKNOWN)
    tag_name = key[len("aws:PrincipalTag/") :] if key_lower.startswith(
        "aws:principaltag/"
    ) else key
    value = context.principal_tags.get(tag_name)
    if value is not None:
        return KeyResolution(KeyState.PRESENT, (value,))
    return KeyResolution(KeyState.ABSENT)


def _resolve_resource_tag(
    key: str, key_lower: str, context: PolicyVariableContext,
) -> KeyResolution:
    if not context.resource_known:
        return KeyResolution(KeyState.UNKNOWN)
    tag_name = key[len("aws:ResourceTag/") :] if key_lower.startswith(
        "aws:resourcetag/"
    ) else key
    value = context.resource_tags.get(tag_name)
    if value is not None:
        return KeyResolution(KeyState.PRESENT, (value,))
    return KeyResolution(KeyState.ABSENT)


def _resolve_principal_arn(context: PolicyVariableContext) -> KeyResolution:
    """Resolve aws:PrincipalArn with role-form synthetic multi-value.

    Why: at runtime, aws:PrincipalArn for a role session resolves to
    ``arn:aws:sts::ACCT:assumed-role/RoleName/SessionName``, *not* the
    role's own ARN. Real policies use both forms — some authors write
    ``StringEquals`` against the role ARN form, others use ``ArnLike``
    against the assumed-role pattern. To match either, we return a
    synthetic two-element set when the principal is a role: the literal
    role ARN and the assumed-role wildcard pattern. Operators OR across
    the set via the ForAnyValue-style multi-value handling in the
    condition evaluator.

    This is the AWS-semantics gotcha called out in the design plan; do
    not "simplify" by returning only one form.
    """
    arn = context.values.get("aws:principalarn")
    if arn is None:
        if context.principal_known:
            return KeyResolution(KeyState.ABSENT)
        return KeyResolution(KeyState.UNKNOWN)

    if ":role/" in arn:
        # Synthesize assumed-role wildcard form alongside the role ARN.
        # arn:aws:iam::ACCT:role/RoleName -> arn:aws:sts::ACCT:assumed-role/RoleName/*
        prefix, role_part = arn.split(":role/", 1)
        # prefix == "arn:aws:iam::ACCT"; account is the last segment.
        sts_arn = (
            prefix.replace(":iam::", ":sts::")
            + ":assumed-role/"
            + role_part
            + "/*"
        )
        return KeyResolution(KeyState.PRESENT, (arn, sts_arn))

    return KeyResolution(KeyState.PRESENT, (arn,))


def _resolve_userid(context: PolicyVariableContext) -> KeyResolution:
    """Resolve aws:userid with role-form synthetic multi-value.

    Why: at runtime aws:userid for a role session is ``RoleId:SessionName``
    (e.g. ``AROAEXAMPLE:my-session``). We know RoleId but not the
    session name, so we return both the bare RoleId (for exact StringEquals
    against the role) and a wildcard pattern ``RoleId:*`` (for StringLike
    against session-tagged policies).
    """
    userid = context.values.get("aws:userid")
    if userid is None:
        if context.principal_known:
            return KeyResolution(KeyState.ABSENT)
        return KeyResolution(KeyState.UNKNOWN)

    principal_type = context.values.get("aws:principaltype", "").lower()
    if principal_type in {"assumedrole", "role"}:
        return KeyResolution(KeyState.PRESENT, (userid, f"{userid}:*"))

    return KeyResolution(KeyState.PRESENT, (userid,))


def _resolve_org_key(key_lower: str, context: PolicyVariableContext) -> KeyResolution:
    if not context.org_data_known:
        return KeyResolution(KeyState.UNKNOWN)
    value = context.values.get(key_lower)
    if value is not None:
        return KeyResolution(KeyState.PRESENT, (value,))
    return KeyResolution(KeyState.ABSENT)


def _resolve_principal_metadata(
    key_lower: str, context: PolicyVariableContext,
) -> KeyResolution:
    if not context.principal_known:
        return KeyResolution(KeyState.UNKNOWN)
    value = context.values.get(key_lower)
    if value is not None:
        return KeyResolution(KeyState.PRESENT, (value,))
    return KeyResolution(KeyState.ABSENT)
