import json
from collections.abc import Iterable
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, ValidationError

from openhound_aws.statements import ConditionResult, EvaluationContext, Statement


class ConditionAlternative(BaseModel):
    """One unresolved policy statement that may satisfy a policy scope."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    statement_id: str | None = None
    policy_identifier: str | None = None
    condition: dict[str, Any] | str | None = None
    effect: Literal["Allow", "Deny"] = "Allow"
    resolution: str = "unknown"
    defaulted: bool = True

    def allows(self, context: EvaluationContext) -> bool:
        """Return whether this unresolved statement remains statically possible."""
        condition = self.condition
        if isinstance(condition, str):
            try:
                condition = json.loads(condition)
            except json.JSONDecodeError:
                return True
        if not isinstance(condition, dict):
            return True
        try:
            statement = Statement.model_validate(
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": condition,
                }
            )
        except ValidationError:
            return True
        result = statement.evaluate_conditions(context)
        if self.effect == "Deny":
            return result != ConditionResult.TRUE
        return result != ConditionResult.FALSE


class ConditionScope(BaseModel):
    """Policy layer or attachment scope satisfied by any alternative statement."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    evaluation_type: str
    evaluation_scope: str | None = None
    alternatives: tuple[ConditionAlternative, ...]

    def allows(self, context: EvaluationContext) -> bool:
        """Return whether at least one statement can satisfy this scope."""
        return not self.alternatives or any(
            alternative.allows(context) for alternative in self.alternatives
        )


class ConditionPath(BaseModel):
    """One authorization path requiring every included policy scope."""

    model_config = ConfigDict(frozen=True)

    all_of: tuple[ConditionScope, ...]

    def allows(self, context: EvaluationContext) -> bool:
        """Return whether every required scope remains statically possible."""
        return all(scope.allows(context) for scope in self.all_of)


class ConditionEvidence(BaseModel):
    """Boolean condition evidence attached to a possible permission edge."""

    model_config = ConfigDict(frozen=True)

    any_of: tuple[ConditionPath, ...] = ()

    def __bool__(self) -> bool:
        """Treat an unconditional evidence set as falsey for edge metadata."""
        return bool(self.any_of)

    @classmethod
    def empty(cls) -> Self:
        """Return the shared immutable empty evidence value."""
        if cls is ConditionEvidence:
            return EMPTY_CONDITION_EVIDENCE
        return cls()

    @classmethod
    def from_json(cls, value: str | None) -> Self:
        """Parse the current DuckDB evidence JSON into one authorization path."""
        if not value:
            return cls.empty()
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return cls.empty()
        if isinstance(parsed, dict) and "any_of" in parsed:
            return cls.model_validate(parsed)
        if not isinstance(parsed, list) or not parsed:
            return cls.empty()

        scopes: list[ConditionScope] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            if "alternatives" in item:
                scopes.append(ConditionScope.model_validate(item))
                continue

            alternative = ConditionAlternative.model_validate(item)
            scopes.append(
                ConditionScope(
                    evaluation_type=str(item.get("evaluation_type", "unknown")),
                    evaluation_scope=item.get("evaluation_scope"),
                    alternatives=(alternative,),
                )
            )
        return (
            cls(any_of=(ConditionPath(all_of=tuple(scopes)),))
            if scopes
            else cls.empty()
        )

    @classmethod
    def from_scope(
        cls,
        *,
        evaluation_type: str,
        evaluation_scope: str | None,
        statement_id: str | None,
        condition: dict[str, Any] | str | None,
        policy_identifier: str | None = None,
        effect: Literal["Allow", "Deny"] = "Allow",
        resolution: str = "unknown",
        defaulted: bool = True,
    ) -> Self:
        """Construct one unresolved statement as a complete evidence path."""
        return cls(
            any_of=(
                ConditionPath(
                    all_of=(
                        ConditionScope(
                            evaluation_type=evaluation_type,
                            evaluation_scope=evaluation_scope,
                            alternatives=(
                                ConditionAlternative(
                                    statement_id=statement_id,
                                    policy_identifier=policy_identifier,
                                    condition=condition,
                                    effect=effect,
                                    resolution=resolution,
                                    defaulted=defaulted,
                                ),
                            ),
                        ),
                    )
                ),
            )
        )

    def require(self, *others: "ConditionEvidence") -> Self:
        """Combine evidence sets whose complete authorization paths are all required."""
        result = self
        for other in others:
            if not result:
                result = other
                continue
            if not other:
                continue
            result = type(self)(
                any_of=tuple(
                    ConditionPath(all_of=left.all_of + right.all_of)
                    for left in result.any_of
                    for right in other.any_of
                )
            )
        return result

    def alternative(self, *others: "ConditionEvidence") -> Self:
        """Combine independent authorization paths that can each grant access."""
        result = self
        for other in others:
            if not result or not other:
                return type(self).empty()
            result = type(self)(any_of=result.any_of + other.any_of)
        return result

    def allows(self, context: EvaluationContext) -> bool:
        """Return whether at least one complete authorization path remains possible."""
        return not self or any(path.allows(context) for path in self.any_of)

    def to_json(self) -> str:
        """Serialize evidence only when exporting it as graph metadata."""
        return self.model_dump_json(exclude_none=True) if self else ""


EMPTY_CONDITION_EVIDENCE = ConditionEvidence()


def empty_condition_evidence() -> ConditionEvidence:
    """Return the shared immutable empty evidence value for default factories."""
    return EMPTY_CONDITION_EVIDENCE


def require_condition_evidence(
    evidence: Iterable[ConditionEvidence],
) -> ConditionEvidence:
    """Combine a sequence of simultaneously required evidence sets."""
    result = EMPTY_CONDITION_EVIDENCE
    for item in evidence:
        result = result.require(item)
    return result


def alternative_condition_evidence(
    evidence: Iterable[ConditionEvidence],
) -> ConditionEvidence:
    """Combine alternative authorization sources, including unconditional ones."""
    items = tuple(evidence)
    if not items or any(not item for item in items):
        return EMPTY_CONDITION_EVIDENCE
    result = items[0]
    return result.alternative(*items[1:])
