"""Typed AWS policy statement and condition evaluation contracts."""

import re
from enum import StrEnum
from fnmatch import fnmatchcase
from functools import lru_cache
from itertools import product
from typing import TYPE_CHECKING, Annotated, Literal, Self

from dlt.common import json
from pydantic import BaseModel, Field, ValidationError, field_validator

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

MODIFIER_RE = r"^((?P<modifier>ForAnyValue|ForAllValues):)?(?P<condition>.*)$"
POLICY_VARIABLE_RE = re.compile(r"\$\{(?P<expression>[^}]+)}")
POLICY_VARIABLE_LITERALS = {"$": "$", "*": "*", "?": "?"}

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

        return cls.from_principal_values(
            principal_arn,
            lookup.principal_condition_values(principal_arn),
        )

    @classmethod
    def from_principal_values(
        cls,
        principal_arn: str,
        principal_values: tuple | None,
    ) -> Self:
        """Construct a principal context from an individual or batched lookup."""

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

        resource_tag_lookup = getattr(lookup, "principal_resource_tags", None)
        if callable(resource_tag_lookup):
            resource_tag_values = resource_tag_lookup(resource_arn)
            resource_tags = (
                self._parse_tags(resource_tag_values)
                if resource_tag_values is not None
                else None
            )
        else:
            resource_values = lookup.principal_condition_values(resource_arn)
            resource_tags = (
                self._parse_tags(resource_values[4])
                if resource_values
                and len(resource_values) > 5
                and resource_values[5]
                else None
            )
        return self.model_copy(update={"resource_tags": resource_tags})

    def with_resource(
        self,
        lookup: "AWSLookup",
        resource_arn: str,
    ) -> Self:
        """Add known tags for any collected resource condition context."""
        resource_tag_lookup = getattr(lookup, "resource_condition_tags", None)
        if not callable(resource_tag_lookup):
            return self.with_resource_principal(lookup, resource_arn)
        values = resource_tag_lookup(resource_arn)
        return self.model_copy(
            update={
                "resource_tags": self._parse_tags(values)
                if values is not None
                else None
            }
        )

    def values_for(self, key: str) -> list[str] | None:
        normalized_key = key.casefold()
        if normalized_key.startswith("aws:principaltag/"):
            if self.principal_tags is None:
                return None
            tag_key = normalized_key.partition("/")[2]
            return next(
                (
                    values
                    for key, values in self.principal_tags.items()
                    if key.casefold() == tag_key
                ),
                [],
            )
        if normalized_key.startswith(("aws:resourcetag/", "ec2:resourcetag/")):
            if self.resource_tags is None:
                return None
            tag_key = normalized_key.partition("/")[2]
            return next(
                (
                    values
                    for key, values in self.resource_tags.items()
                    if key.casefold() == tag_key
                ),
                [],
            )
        if normalized_key == "ec2:managedresourceoperator":
            if self.resource_tags is None:
                return None
            return []
        field_name = next(
            (
                field
                for context_key, field in CONDITION_KEY_FIELDS.items()
                if context_key.casefold() == normalized_key
            ),
            None,
        )
        if field_name is None:
            return None
        value = getattr(self, field_name)
        if value is None:
            if any(
                absent_key.casefold() == normalized_key
                for absent_key in self.known_absent
            ):
                return []
            return None
        if isinstance(value, list):
            return value
        return [value]

    @staticmethod
    def _parse_policy_variable(expression: str) -> tuple[str, str | None]:
        key, separator, default = expression.partition(",")
        if not separator:
            return key.strip(), None
        default = default.strip()
        if (
            len(default) >= 2
            and default[0] == default[-1]
            and default[0] in {"'", '"'}
        ):
            default = default[1:-1]
        return key.strip(), default

    def _resolve_policy_value(
        self,
        value: str,
        *,
        variables_enabled: bool,
    ) -> list[str] | None:
        if not variables_enabled or "${" not in value:
            return [value]

        resolved = [value]
        for variable in POLICY_VARIABLE_RE.finditer(value):
            expression = variable.group("expression").strip()
            literal = POLICY_VARIABLE_LITERALS.get(expression)
            if literal is not None:
                replacements = [literal]
            else:
                key, default = self._parse_policy_variable(expression)
                replacements = self.values_for(key)
                if not replacements:
                    if default is not None:
                        replacements = [default]
                    elif replacements is None:
                        return None
                    else:
                        return []

            resolved = [
                current.replace(variable.group(0), replacement, 1)
                for current, replacement in product(resolved, replacements)
            ]
        return resolved

    def resolve_policy_values(
        self,
        values: list[str],
        *,
        variables_enabled: bool = True,
    ) -> list[str] | None:
        resolved: list[str] = []
        for value in values:
            value_resolutions = self._resolve_policy_value(
                value,
                variables_enabled=variables_enabled,
            )
            if value_resolutions is None:
                return None
            resolved.extend(value_resolutions)
        return resolved

    def resolve_resource_selector(
        self,
        selector: str,
        *,
        variables_enabled: bool = True,
    ) -> list[str] | None:
        """Resolve variables only in the resource component of one ARN selector."""
        if not variables_enabled or "${" not in selector:
            return [selector]

        parts = selector.split(":", 5)
        if len(parts) != 6 or parts[0] != "arn":
            return [selector]

        resource_values = self._resolve_policy_value(
            parts[5],
            variables_enabled=True,
        )
        if resource_values is None:
            return None
        return [":".join((*parts[:5], value)) for value in resource_values]

    def resolve_resource_values(
        self,
        selectors: list[str],
        *,
        variables_enabled: bool = True,
    ) -> list[str] | None:
        """Resolve variables only in the resource component of ARN selectors."""
        resolved: list[str] = []
        for selector in selectors:
            selector_values = self.resolve_resource_selector(
                selector,
                variables_enabled=variables_enabled,
            )
            if selector_values is None:
                return None
            resolved.extend(selector_values)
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
        *,
        variables_enabled: bool = True,
    ) -> ConditionResult:
        actual = context.values_for(pattern.key)
        if actual is None:
            return ConditionResult.UNKNOWN

        policy_values = (
            pattern.value if isinstance(pattern.value, list) else [pattern.value]
        )
        expected = context.resolve_policy_values(
            policy_values,
            variables_enabled=variables_enabled,
        )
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

    def evaluate(
        self,
        context: EvaluationContext,
        *,
        variables_enabled: bool = True,
    ) -> ConditionResult:
        result = ConditionResult.TRUE
        for pattern in self.patterns:
            pattern_result = self.evaluate_pattern(
                pattern,
                context,
                variables_enabled=variables_enabled,
            )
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

    def evaluate(
        self,
        context: EvaluationContext,
        *,
        variables_enabled: bool = True,
    ) -> ConditionResult:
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

    @property
    def has_resource_policy_variables(self) -> bool:
        """Return whether Resource or NotResource needs request context."""
        return any(
            "${" in selector
            for selector in (
                *self._as_list(self.resource),
                *self._as_list(self.not_resource),
            )
        )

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

    def matches_resource(
        self,
        resource_arn: str,
        context: EvaluationContext | None = None,
        *,
        variables_enabled: bool = True,
    ) -> bool:
        result, _ = self.resource_match_details(
            resource_arn,
            context,
            variables_enabled=variables_enabled,
        )
        return result == ConditionResult.TRUE

    def resource_match_details(
        self,
        resource_arn: str,
        context: EvaluationContext | None = None,
        *,
        variables_enabled: bool = True,
    ) -> tuple[ConditionResult, int]:
        """Return the three-valued selector result and concrete expansion count."""
        resources = self._as_list(self.resource)
        if resources:
            has_unknown = False
            expansion_count = 0
            for selector in resources:
                resolved = (
                    context.resolve_resource_selector(
                        selector,
                        variables_enabled=variables_enabled,
                    )
                    if context is not None
                    else (
                        None
                        if variables_enabled and "${" in selector
                        else [selector]
                    )
                )
                if resolved is None:
                    has_unknown = True
                    continue
                expansion_count += len(resolved)
                if any(
                    self._matches_selector(resource_arn, value)
                    for value in resolved
                ):
                    return ConditionResult.TRUE, expansion_count
            return (
                ConditionResult.UNKNOWN if has_unknown else ConditionResult.FALSE,
                expansion_count,
            )

        not_resources = self._as_list(self.not_resource)
        if not not_resources:
            return ConditionResult.TRUE, 0

        has_unknown = False
        expansion_count = 0
        for selector in not_resources:
            resolved = (
                context.resolve_resource_selector(
                    selector,
                    variables_enabled=variables_enabled,
                )
                if context is not None
                else (
                    None
                    if variables_enabled and "${" in selector
                    else [selector]
                )
            )
            if resolved is None:
                has_unknown = True
                continue
            expansion_count += len(resolved)
            if any(
                self._matches_selector(resource_arn, value) for value in resolved
            ):
                return ConditionResult.FALSE, expansion_count
        return (
            ConditionResult.UNKNOWN if has_unknown else ConditionResult.TRUE,
            expansion_count,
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

    def evaluate_conditions(
        self,
        context: EvaluationContext,
        *,
        variables_enabled: bool = True,
    ) -> ConditionResult:
        if self.conditions is None:
            return ConditionResult.TRUE

        result = ConditionResult.TRUE
        for condition in self.conditions:
            condition_result = condition.evaluate(
                context,
                variables_enabled=variables_enabled,
            )
            if condition_result == ConditionResult.FALSE:
                return ConditionResult.FALSE
            if condition_result == ConditionResult.UNKNOWN:
                result = ConditionResult.UNKNOWN
        return result


@lru_cache(maxsize=256)
def parse_statement(statement_json: str) -> Statement | None:
    """Parse and cache a policy statement, ignoring unsupported row shapes."""
    try:
        return Statement.model_validate_json(statement_json)
    except ValidationError:
        return None
