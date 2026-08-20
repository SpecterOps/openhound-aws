from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class PermissionProjection(StrEnum):
    """Primary graph projection that consumes an allowed action."""

    STANDARD = "standard"
    PRINCIPAL = "principal"
    ROLE = "role"
    KMS = "kms"
    LAMBDA = "lambda"
    EC2 = "ec2"
    SSM = "ssm"
    S3 = "s3"

    @property
    def dispatch_to_resource_account(self) -> bool:
        """Return whether conversion needs the target account's service context."""
        return self in {
            PermissionProjection.ROLE,
            PermissionProjection.KMS,
            PermissionProjection.LAMBDA,
            PermissionProjection.EC2,
            PermissionProjection.SSM,
            PermissionProjection.S3,
        }


class ResourcePolicyMode(StrEnum):
    """How an identity-derived request interacts with a resource policy."""

    NONE = "none"
    DENY_ONLY = "deny_only"
    CROSS_ACCOUNT_ALLOW = "cross_account_allow"
    REQUIRE_ALLOW = "require_allow"


@dataclass(frozen=True, slots=True)
class ActionTargetDefinition:
    mode: Literal["account", "parent", "self"]
    resource_path: str | None = None
    action_scope: Literal["action", "resource_type"] = "action"
    region_scope: Literal["global", "regional"] = "global"
    parent_resource_type: str | None = None
    resource_suffix: str | None = None
    preserve_evaluation_target: bool = False
    account_local: bool = False


@dataclass(frozen=True, slots=True)
class PermissionDefinition:
    action: str
    edge_kind: str | None
    resource_types: frozenset[str]
    projection: PermissionProjection = PermissionProjection.STANDARD
    accepts_resource_policy: bool = False
    resource_policy_mode: ResourcePolicyMode = ResourcePolicyMode.NONE
    target: ActionTargetDefinition | None = None
    derived_edge_kinds: frozenset[str] = frozenset()
