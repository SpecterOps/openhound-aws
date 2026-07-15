"""Typed AWS policy statement and condition evaluation contracts."""

import re
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Annotated, Literal, Self, cast

from pydantic import BaseModel, Field, field_validator

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

MODIFIER_RE = r"^((?P<modifier>ForAnyValue|ForAllValues):)?(?P<condition>.*)$"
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
]
type MODIFIERS = Literal["ForAnyValue", "ForAllValues"]
type PrincipalValue = str | list[str]
type PrincipalBlock = str | dict[str, PrincipalValue]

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
    resource_account_id: str | None = None
    resource_org_id: str | None = None
    resource_org_paths: list[str] | None = None
    known_absent: set[CONDITION_KEYS] = Field(default_factory=set)

    @classmethod
    def from_principal(
        cls,
        lookup: "AWSLookup",
        principal_arn: str,
        resource_account_id: str | None = None,
    ) -> Self:
        principal_values = lookup.principal_condition_values(principal_arn)
        principal_account_id = principal_values[0] if principal_values else None
        principal_type = principal_values[1] if principal_values else None
        username = principal_values[2] if principal_values else None
        user_id = principal_values[3] if principal_values else None
        principal_organization = (
            lookup.account_organization(principal_account_id)
            if principal_account_id
            else None
        )
        resource_organization = (
            lookup.account_organization(resource_account_id)
            if resource_account_id
            else None
        )

        return cls(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            principal_org_id=principal_organization[0]
            if principal_organization
            else None,
            principal_org_paths=[principal_organization[1]]
            if principal_organization and principal_organization[1]
            else None,
            principal_type=principal_type,
            user_id=user_id,
            username=username,
            resource_account_id=resource_account_id,
            resource_org_id=resource_organization[0]
            if resource_organization
            else None,
            resource_org_paths=[resource_organization[1]]
            if resource_organization and resource_organization[1]
            else None,
        )

    def values_for(self, key: str) -> list[str] | None:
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

        expected = pattern.value if isinstance(pattern.value, list) else [pattern.value]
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
    not_principal: PrincipalBlock | None = Field(
        alias="NotPrincipal", default=None
    )
    action: str | list[str] | None = Field(alias="Action", default=None)
    not_action: str | list[str] | None = Field(alias="NotAction", default=None)
    resource: str | list[str] | None = Field(alias="Resource", default=None)
    not_resource: str | list[str] | None = Field(alias="NotResource", default=None)
    conditions: list[ConditionType] | None = Field(
        alias="Condition", default=None
    )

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
    def _principal_values(principal: PrincipalBlock | None) -> list[str]:
        if isinstance(principal, str):
            return [principal]
        if not isinstance(principal, dict):
            return []
        values = principal.get("AWS")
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
    def _matches_principal_selector(
        cls, principal_arn: str, selector: str
    ) -> bool:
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
                self._matches_selector(resource_arn, selector)
                for selector in resources
            )

        not_resources = self._as_list(self.not_resource)
        return not not_resources or not any(
            self._matches_selector(resource_arn, selector)
            for selector in not_resources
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
