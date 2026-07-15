import re
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator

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

    def values_for(self, key: CONDITION_KEYS) -> list[str] | None:
        value = getattr(self, CONDITION_KEY_FIELDS[key])
        if value is None:
            return None
        if isinstance(value, list):
            return value
        return [value]


class ConditionModifier(StrEnum):
    FOR_ALL_VALUES = "ForAllValues"
    FOR_ANY_VALUE = "ForAnyValue"


class Pattern(BaseModel):
    key: CONDITION_KEYS
    value: str | list[str]


class Condition(BaseModel):
    modifier: str | None = None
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

    def evaluate_pattern(
        self,
        pattern: Pattern,
        context: EvaluationContext,
    ) -> ConditionResult:
        actual = context.values_for(pattern.key)
        if actual is None:
            return ConditionResult.UNKNOWN

        expected = pattern.value if isinstance(pattern.value, list) else [pattern.value]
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
    | NullCondition,
    Field(discriminator="condition"),
]


class Statement(BaseModel):
    sid: str | None = None
    effect: str = Field(alias="Effect")
    action: str | list[str] | None = Field(alias="Action", default=None)
    not_action: str | list[str] | None = Field(alias="NotAction", default=None)
    resource: str | list[str] | None = Field(alias="Resource", default=None)
    not_resource: str | list[str] | None = Field(alias="NotResource", default=None)
    conditions: list[ConditionType] | None = Field(alias="Condition")

    @field_validator("conditions", mode="before")
    @classmethod
    def to_list(cls, value: dict) -> list:
        if value is None:
            return None

        all_conditions = []
        for condition, patterns in value.items():
            check_modifier = re.search(MODIFIER_RE, condition)
            matched = check_modifier.groupdict()
            all_conditions.append(
                {
                    "condition": matched["condition"],
                    "patterns": patterns,
                    "modifier": matched["modifier"],
                }
            )
        return all_conditions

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
