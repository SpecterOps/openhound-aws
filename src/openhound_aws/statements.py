"""Typed AWS policy statement and condition evaluation contracts."""

import json
import re
from enum import StrEnum
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import TYPE_CHECKING, Annotated, Literal, Self, cast

from pydantic import BaseModel, Field, ValidationError, field_validator

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

MODIFIER_RE = r"^((?P<modifier>ForAnyValue|ForAllValues):)?(?P<condition>.*)$"
POLICY_VARIABLE_RE = re.compile(r"^\$\{(?P<key>[^}]+)}$")

# All static conditions we can evaluate
type CONDITION_KEYS = Literal[
    "aws:PrincipalAccount",
    "aws:PrincipalArn",
    "aws:PrincipalOrgID",
    "aws:PrincipalOrgPaths",
    "aws:PrincipalType",
    "aws:ResourceAccount",
    "aws:ResourceOrgID",
    "aws:ResourceOrgPaths",
    "aws:userid",
    "aws:username",
    "iam:PassedToService",
    "kms:CallerAccount",
    "kms:ViaService",
]
type MODIFIERS = Literal["ForAnyValue", "ForAllValues"]
type PrincipalValue = str | list[str]
type PrincipalBlock = str | dict[str, PrincipalValue]


# Field mapping of conditions we can evaluate against the target column/field name
CONDITION_KEY_FIELDS: dict[CONDITION_KEYS, str] = {
    "aws:PrincipalAccount": "principal_account_id",
    "aws:PrincipalArn": "principal_arn",
    "aws:PrincipalOrgID": "principal_org_id",
    "aws:PrincipalOrgPaths": "principal_org_paths",
    "aws:PrincipalType": "principal_type",
    "aws:ResourceAccount": "resource_account_id",
    "aws:ResourceOrgID": "resource_org_id",
    "aws:ResourceOrgPaths": "resource_org_paths",
    "aws:userid": "user_id",
    "aws:username": "username",
    "iam:PassedToService": "passed_to_service",
    "kms:CallerAccount": "kms_caller_account",
    "kms:ViaService": "kms_via_service",
}


class ConditionResult(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class EvaluationContext(BaseModel):
    principal_arn: str | list[str] | None = None
    principal_account_id: str | None = None
    principal_org_id: str | None = None
    principal_org_paths: list[str] | None = None
    principal_type: str | None = None
    user_id: str | None = None
    username: str | None = None
    passed_to_service: str | None = None
    kms_caller_account: str | None = None
    kms_via_service: str | None = None
    resource_account_id: str | None = None
    resource_org_id: str | None = None
    resource_org_paths: list[str] | None = None
    principal_tags: dict[str, list[str]] | None = None
    resource_tags: dict[str, list[str]] | None = None
    known_absent: set[CONDITION_KEYS] = Field(default_factory=set)

    @staticmethod
    def _parse_tags(value: object) -> dict[str, list[str]]:
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except json.JSONDecodeError:
                return {}
        if not isinstance(value, list):
            return {}

        tags: dict[str, list[str]] = {}
        for item in value:
            if not isinstance(item, dict):
                continue
            key = item.get("Key", item.get("key"))
            tag_value = item.get("Value", item.get("value"))
            if not isinstance(key, str) or tag_value is None:
                continue
            tags.setdefault(key.casefold(), []).append(str(tag_value))
        return tags

    @classmethod
    def from_principal(
        cls,
        lookup: "AWSLookup",
        principal_arn: str,
    ) -> Self:
        """Construct EvaluationContext by querying DuckDB for the principal ARN."""

        # Query DuckDB and return any field that can be used as context for evaluation
        principal_values = lookup.principal_condition_values(principal_arn)
        principal_tags = (
            cls._parse_tags(principal_values[4])
            if principal_values and len(principal_values) > 5 and principal_values[5]
            else None
        )

        return cls(
            principal_arn=principal_arn,
            principal_account_id=principal_values[0] if principal_values else None,
            principal_org_id=principal_values[6]
            if principal_values and len(principal_values) > 6
            else None,
            principal_org_paths=[principal_values[7]]
            if principal_values and len(principal_values) > 7 and principal_values[7]
            else None,
            principal_type=principal_values[1] if principal_values else None,
            user_id=principal_values[3] if principal_values else None,
            username=principal_values[2] if principal_values else None,
            principal_tags=principal_tags,
        )

    def with_resource_account(
        self,
        lookup: "AWSLookup",
        resource_account_id: str | None,
    ) -> Self:
        resource_organization = (
            lookup.account_organization(resource_account_id)
            if resource_account_id
            else None
        )
        return self.model_copy(
            update={
                "resource_account_id": resource_account_id,
                "resource_org_id": resource_organization[0]
                if resource_organization
                else None,
                "resource_org_paths": [resource_organization[1]]
                if resource_organization and resource_organization[1]
                else None,
            }
        )

    def with_resource_principal(
        self,
        lookup: "AWSLookup",
        resource_arn: str,
    ) -> Self:
        """Add resource tags collected through the IAM principal inventory."""

        resource_values = lookup.principal_condition_values(resource_arn)
        resource_tags = (
            self._parse_tags(resource_values[4])
            if resource_values and len(resource_values) > 4
            else None
        )
        return self.model_copy(update={"resource_tags": resource_tags})

    def values_for(self, key: str) -> list[str] | None:
        normalized_key = key.casefold()
        if normalized_key.startswith("aws:principaltag/"):
            if self.principal_tags is None:
                return None
            tag_key = normalized_key.partition("/")[2]
            return self.principal_tags.get(tag_key, [])
        if normalized_key.startswith("aws:resourcetag/"):
            if self.resource_tags is None:
                return None
            tag_key = normalized_key.partition("/")[2]
            return self.resource_tags.get(tag_key, [])
        if key not in CONDITION_KEY_FIELDS:
            return None
        field_name = CONDITION_KEY_FIELDS[cast(CONDITION_KEYS, key)]
        value = getattr(self, field_name)
        if value is None:
            if key in self.known_absent:
                return []
            return None
        if isinstance(value, list):
            return value
        return [value]

    def resolve_policy_values(self, values: list[str]) -> list[str] | None:
        resolved: list[str] = []
        for value in values:
            variable = POLICY_VARIABLE_RE.fullmatch(value)
            if variable is None:
                resolved.append(value)
                continue
            variable_values = self.values_for(variable.group("key"))
            if variable_values is None:
                return None
            resolved.extend(variable_values)
        return resolved


class ConditionModifier(StrEnum):
    FOR_ALL_VALUES = "ForAllValues"
    FOR_ANY_VALUE = "ForAnyValue"


class Pattern(BaseModel):
    # Unknown keys remain parseable so callers can preserve unresolved evidence.
    key: str
    value: str | list[str]


class Condition(BaseModel):
    modifier: str | None = None
    if_exists: bool = False
    patterns: list[Pattern]

    @field_validator("patterns", mode="before")
    @classmethod
    def to_list(cls, value: dict) -> list:
        if value is None:
            return None

        all_patterns = []
        for match_key, match_value in value.items():
            all_patterns.append({"key": match_key, "value": match_value})

        return all_patterns

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        raise NotImplementedError

    def match_missing(self, expected: list[str]) -> bool:
        return False

    def evaluate_pattern(
        self,
        pattern: Pattern,
        context: EvaluationContext,
    ) -> ConditionResult:
        actual = context.values_for(pattern.key)
        if actual is None:
            return ConditionResult.UNKNOWN

        policy_values = (
            pattern.value if isinstance(pattern.value, list) else [pattern.value]
        )
        expected = context.resolve_policy_values(policy_values)
        if expected is None:
            return ConditionResult.UNKNOWN
        if not actual:
            if isinstance(self, NullCondition):
                result = self.match_missing(expected)
            elif self.if_exists:
                result = True
            elif self.modifier == ConditionModifier.FOR_ALL_VALUES:
                result = True
            elif self.modifier == ConditionModifier.FOR_ANY_VALUE:
                result = False
            elif self.modifier is None:
                result = self.match_missing(expected)
            else:
                return ConditionResult.UNKNOWN
            return ConditionResult.TRUE if result else ConditionResult.FALSE

        matches = [self.match_value(value, expected) for value in actual]

        if self.modifier == ConditionModifier.FOR_ALL_VALUES:
            result = all(matches)
        elif self.modifier in (None, ConditionModifier.FOR_ANY_VALUE):
            result = any(matches)
        else:
            return ConditionResult.UNKNOWN

        return ConditionResult.TRUE if result else ConditionResult.FALSE

    def evaluate(self, context: EvaluationContext) -> ConditionResult:
        result = ConditionResult.TRUE
        for pattern in self.patterns:
            pattern_result = self.evaluate_pattern(pattern, context)
            if pattern_result == ConditionResult.FALSE:
                return ConditionResult.FALSE
            if pattern_result == ConditionResult.UNKNOWN:
                result = ConditionResult.UNKNOWN
        return result


class StringEqualsCondition(Condition):
    condition: Literal["StringEquals"] = "StringEquals"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual in expected


class StringNotEqualsCondition(Condition):
    condition: Literal["StringNotEquals"] = "StringNotEquals"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual not in expected

    def match_missing(self, expected: list[str]) -> bool:
        return True


class StringEqualsIgnoreCaseCondition(Condition):
    condition: Literal["StringEqualsIgnoreCase"] = "StringEqualsIgnoreCase"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual.casefold() in {value.casefold() for value in expected}


class StringNotEqualsIgnoreCaseCondition(Condition):
    condition: Literal["StringNotEqualsIgnoreCase"] = "StringNotEqualsIgnoreCase"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual.casefold() not in {value.casefold() for value in expected}

    def match_missing(self, expected: list[str]) -> bool:
        return True


class StringLikeCondition(Condition):
    condition: Literal["StringLike"] = "StringLike"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return any(fnmatchcase(actual, pattern) for pattern in expected)


class StringNotLikeCondition(Condition):
    condition: Literal["StringNotLike"] = "StringNotLike"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return all(not fnmatchcase(actual, pattern) for pattern in expected)

    def match_missing(self, expected: list[str]) -> bool:
        return True


class ArnEqualsCondition(Condition):
    condition: Literal["ArnEquals"] = "ArnEquals"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual in expected


class ArnNotEqualsCondition(Condition):
    condition: Literal["ArnNotEquals"] = "ArnNotEquals"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual not in expected

    def match_missing(self, expected: list[str]) -> bool:
        return True


class ArnLikeCondition(Condition):
    condition: Literal["ArnLike"] = "ArnLike"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return any(fnmatchcase(actual, pattern) for pattern in expected)


class ArnNotLikeCondition(Condition):
    condition: Literal["ArnNotLike"] = "ArnNotLike"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return all(not fnmatchcase(actual, pattern) for pattern in expected)

    def match_missing(self, expected: list[str]) -> bool:
        return True


class BoolCondition(Condition):
    condition: Literal["Bool"] = "Bool"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return actual.casefold() in {value.casefold() for value in expected}


class NullCondition(Condition):
    condition: Literal["Null"] = "Null"

    def match_value(
        self,
        actual: str,
        expected: list[str],
    ) -> bool:
        return "false" in {value.casefold() for value in expected}

    def match_missing(self, expected: list[str]) -> bool:
        return "true" in {value.casefold() for value in expected}


class UnsupportedCondition(Condition):
    condition: Literal["Unsupported"] = "Unsupported"
    operator: str

    def evaluate(self, context: EvaluationContext) -> ConditionResult:
        return ConditionResult.UNKNOWN


ConditionType = Annotated[
    StringEqualsCondition
    | StringNotEqualsCondition
    | StringEqualsIgnoreCaseCondition
    | StringNotEqualsIgnoreCaseCondition
    | StringLikeCondition
    | StringNotLikeCondition
    | ArnEqualsCondition
    | ArnNotEqualsCondition
    | ArnLikeCondition
    | ArnNotLikeCondition
    | BoolCondition
    | NullCondition
    | UnsupportedCondition,
    Field(discriminator="condition"),
]

SUPPORTED_CONDITION_OPERATORS = frozenset(
    {
        "ArnEquals",
        "ArnLike",
        "ArnNotEquals",
        "ArnNotLike",
        "Bool",
        "Null",
        "StringEquals",
        "StringEqualsIgnoreCase",
        "StringLike",
        "StringNotEquals",
        "StringNotEqualsIgnoreCase",
        "StringNotLike",
    }
)


class Statement(BaseModel):
    sid: str | None = Field(alias="Sid", default=None)
    effect: str = Field(alias="Effect")
    principal: PrincipalBlock | None = Field(alias="Principal", default=None)
    not_principal: PrincipalBlock | None = Field(alias="NotPrincipal", default=None)
    action: str | list[str] | None = Field(alias="Action", default=None)
    not_action: str | list[str] | None = Field(alias="NotAction", default=None)
    resource: str | list[str] | None = Field(alias="Resource", default=None)
    not_resource: str | list[str] | None = Field(alias="NotResource", default=None)
    conditions: list[ConditionType] | None = Field(alias="Condition", default=None)

    @field_validator("conditions", mode="before")
    @classmethod
    def to_list(cls, value: dict) -> list:
        if value is None:
            return None

        all_conditions = []
        for condition, patterns in value.items():
            check_modifier = re.search(MODIFIER_RE, condition)
            if check_modifier is None:
                raise ValueError(f"Invalid condition operator: {condition}")
            matched = check_modifier.groupdict()
            base_condition = matched["condition"]
            if_exists = base_condition.endswith("IfExists")
            if if_exists:
                base_condition = base_condition.removesuffix("IfExists")
            parsed_condition = (
                base_condition
                if base_condition in SUPPORTED_CONDITION_OPERATORS
                else "Unsupported"
            )
            all_conditions.append(
                {
                    "condition": parsed_condition,
                    "operator": base_condition
                    if parsed_condition == "Unsupported"
                    else None,
                    "patterns": patterns,
                    "modifier": matched["modifier"],
                    "if_exists": if_exists,
                }
            )
        return all_conditions

    @staticmethod
    def _as_list(value: str | list[str] | None) -> list[str]:
        if value is None:
            return []
        return value if isinstance(value, list) else [value]

    @staticmethod
    def _matches_selector(value: str, selector: str) -> bool:
        return fnmatchcase(value, selector)

    @staticmethod
    def _principal_values(
        principal: PrincipalBlock | None,
        principal_type: str = "AWS",
    ) -> list[str]:
        if isinstance(principal, str):
            return [principal]
        if not isinstance(principal, dict):
            return []
        values = principal.get(principal_type)
        if values is None:
            return []
        return values if isinstance(values, list) else [values]

    @staticmethod
    def _principal_account_id(principal_arn: str) -> str | None:
        parts = principal_arn.split(":")
        if len(parts) > 4 and parts[0] == "arn":
            return parts[4] or None
        return None

    @classmethod
    def _matches_principal_selector(cls, principal_arn: str, selector: str) -> bool:
        if selector == "*" or selector == principal_arn:
            return True

        principal_account_id = cls._principal_account_id(principal_arn)
        if selector.isdigit() and len(selector) == 12:
            return selector == principal_account_id
        if selector.endswith(":root"):
            return cls._principal_account_id(selector) == principal_account_id
        return False

    @property
    def is_allow(self) -> bool:
        return self.effect.casefold() == "allow"

    @property
    def is_deny(self) -> bool:
        return self.effect.casefold() == "deny"

    @property
    def aws_principals(self) -> tuple[str, ...]:
        return tuple(self._principal_values(self.principal))

    @property
    def service_principals(self) -> tuple[str, ...]:
        return tuple(self._principal_values(self.principal, "Service"))

    def matches_action(self, action: str) -> bool:
        normalized_action = action.casefold()
        actions = self._as_list(self.action)
        if actions:
            return any(
                self._matches_selector(normalized_action, selector.casefold())
                for selector in actions
            )

        not_actions = self._as_list(self.not_action)
        return bool(not_actions) and not any(
            self._matches_selector(normalized_action, selector.casefold())
            for selector in not_actions
        )

    def matches_resource(self, resource_arn: str) -> bool:
        resources = self._as_list(self.resource)
        if resources:
            return any(
                self._matches_selector(resource_arn, selector) for selector in resources
            )

        not_resources = self._as_list(self.not_resource)
        return not not_resources or not any(
            self._matches_selector(resource_arn, selector) for selector in not_resources
        )

    def matches_principal(self, principal_arn: str) -> bool:
        principals = self._principal_values(self.principal)
        if principals:
            return any(
                self._matches_principal_selector(principal_arn, selector)
                for selector in principals
            )

        not_principals = self._principal_values(self.not_principal)
        return bool(not_principals) and not any(
            self._matches_principal_selector(principal_arn, selector)
            for selector in not_principals
        )

    def evaluate_conditions(self, context: EvaluationContext) -> ConditionResult:
        if self.conditions is None:
            return ConditionResult.TRUE

        result = ConditionResult.TRUE
        for condition in self.conditions:
            condition_result = condition.evaluate(context)
            if condition_result == ConditionResult.FALSE:
                return ConditionResult.FALSE
            if condition_result == ConditionResult.UNKNOWN:
                result = ConditionResult.UNKNOWN
        return result


@lru_cache(maxsize=None)
def parse_statement(statement_json: str) -> Statement | None:
    """Parse and cache a policy statement, ignoring unsupported row shapes."""
    try:
        return Statement.model_validate_json(statement_json)
    except ValidationError:
        return None
