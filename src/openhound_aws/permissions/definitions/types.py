from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class PermissionEvaluationOwner(StrEnum):
    """Python component that finalizes or consumes a permission decision."""

    IDENTITY_FINAL = "identity_final"
    RESOURCE_MODEL = "resource_model"
    PRINCIPAL_MODEL = "principal_model"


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
    evaluation_owner: PermissionEvaluationOwner = (
        PermissionEvaluationOwner.IDENTITY_FINAL
    )
    target: ActionTargetDefinition | None = None
