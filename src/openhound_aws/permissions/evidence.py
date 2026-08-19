from collections.abc import Iterable
from typing import Any, Literal, Self

from dlt.common import json
from pydantic import BaseModel, ConfigDict, ValidationError

from openhound_aws.statements import ConditionResult, EvaluationContext, Statement


class ConditionAlternative(BaseModel):
    """One unresolved policy statement that may satisfy a policy scope."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    statement_id: str | None = None
    policy_identifier: str | None = None
    condition: dict[str, Any] | str | None = None
    resource: list[str] | str | None = None
    not_resource: list[str] | str | None = None
    evaluation_resource_arn: str | None = None
    policy_version: str | None = None
    effect: Literal["Allow", "Deny"] = "Allow"
    resolution: str = "unknown"
    defaulted: bool = True

    @staticmethod
    def _parsed_json_value(value: Any) -> Any:
        """Decode selector/condition JSON transported as text by DuckDB."""
        if not isinstance(value, str):
            return value
        try:
            return json.loads(value)
        except ValueError:
            return value

    @property
    def has_resource_selector(self) -> bool:
        """Return whether this alternative carries deferred selector evidence."""
        return self.resource is not None or self.not_resource is not None

    def resolve(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> ConditionResult:
        """Resolve this alternative as an authorization requirement."""
        condition = self._parsed_json_value(self.condition)
        resource = self._parsed_json_value(self.resource)
        not_resource = self._parsed_json_value(self.not_resource)
        if condition is not None and not isinstance(condition, dict):
            return ConditionResult.UNKNOWN

        statement_document: dict[str, Any] = {
            "Effect": "Allow",
            "Action": "*",
        }
        if resource is not None:
            statement_document["Resource"] = resource
        elif not_resource is not None:
            statement_document["NotResource"] = not_resource
        else:
            statement_document["Resource"] = "*"
        if condition is not None:
            statement_document["Condition"] = condition

        try:
            statement = Statement.model_validate(statement_document)
        except ValidationError:
            return ConditionResult.UNKNOWN

        selector_result = ConditionResult.TRUE
        if self.has_resource_selector:
            target_arn = self.evaluation_resource_arn or resource_arn
            if target_arn is None:
                selector_result = ConditionResult.UNKNOWN
            else:
                selector_result, _ = statement.resource_match_details(
                    target_arn,
                    context,
                    variables_enabled=self.policy_version != "2008-10-17",
                )

        condition_result = (
            statement.evaluate_conditions(
                context,
                variables_enabled=self.policy_version != "2008-10-17",
            )
            if condition is not None
            else ConditionResult.TRUE
        )
        if (
            selector_result == ConditionResult.FALSE
            or condition_result == ConditionResult.FALSE
        ):
            result = ConditionResult.FALSE
        elif (
            selector_result == ConditionResult.UNKNOWN
            or condition_result == ConditionResult.UNKNOWN
        ):
            result = ConditionResult.UNKNOWN
        else:
            result = ConditionResult.TRUE

        if self.effect == "Deny":
            if result == ConditionResult.TRUE:
                return ConditionResult.FALSE
            if result == ConditionResult.FALSE:
                return ConditionResult.TRUE
        return result

    def allows(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> bool:
        """Return whether this unresolved statement remains statically possible."""
        return self.resolve(context, resource_arn) != ConditionResult.FALSE


class ConditionScope(BaseModel):
    """Policy layer or attachment scope satisfied by any alternative statement."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    evaluation_type: str
    evaluation_scope: str | None = None
    alternatives: tuple[ConditionAlternative, ...]

    @property
    def has_resource_selectors(self) -> bool:
        """Return whether any alternative carries a deferred selector."""
        return any(
            alternative.has_resource_selector for alternative in self.alternatives
        )

    def allows(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> bool:
        """Return whether at least one statement can satisfy this scope."""
        return not self.alternatives or any(
            alternative.allows(context, resource_arn)
            for alternative in self.alternatives
        )


class ConditionPath(BaseModel):
    """One authorization path requiring every included policy scope."""

    model_config = ConfigDict(frozen=True)

    all_of: tuple[ConditionScope, ...]

    @property
    def has_resource_selectors(self) -> bool:
        """Return whether any required scope carries a deferred selector."""
        return any(scope.has_resource_selectors for scope in self.all_of)

    def allows(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> bool:
        """Return whether every required scope remains statically possible."""
        return all(scope.allows(context, resource_arn) for scope in self.all_of)


class ConditionEvidence(BaseModel):
    """Boolean condition evidence attached to a possible permission edge."""

    model_config = ConfigDict(frozen=True)

    any_of: tuple[ConditionPath, ...] = ()

    def __bool__(self) -> bool:
        """Treat an unconditional evidence set as falsey for edge metadata."""
        return bool(self.any_of)

    @property
    def has_resource_selectors(self) -> bool:
        """Return whether Python must resolve a deferred Resource selector."""
        return any(path.has_resource_selectors for path in self.any_of)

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
        resource: list[str] | str | None = None,
        not_resource: list[str] | str | None = None,
        evaluation_resource_arn: str | None = None,
        policy_version: str | None = None,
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
                                    resource=resource,
                                    not_resource=not_resource,
                                    evaluation_resource_arn=evaluation_resource_arn,
                                    policy_version=policy_version,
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

    def partition_evaluation_type(self, evaluation_type: str) -> tuple[Self, Self]:
        """Split graph evidence into matching and remaining policy scopes."""

        def filtered(*, matching: bool) -> Self:
            paths = tuple(
                path.model_copy(
                    update={
                        "all_of": tuple(
                            scope
                            for scope in path.all_of
                            if (scope.evaluation_type == evaluation_type) is matching
                        )
                    }
                )
                for path in self.any_of
                if any(
                    (scope.evaluation_type == evaluation_type) is matching
                    for scope in path.all_of
                )
            )
            return type(self)(any_of=paths) if paths else type(self).empty()

        return filtered(matching=True), filtered(matching=False)

    def allows(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> bool:
        """Return whether at least one complete authorization path remains possible."""
        return not self or any(
            path.allows(context, resource_arn) for path in self.any_of
        )

    def resolve(
        self,
        context: EvaluationContext,
        resource_arn: str | None = None,
    ) -> Self | None:
        """Remove satisfied evidence, preserve unknowns, and reject false paths."""
        if not self:
            return type(self).empty()

        unresolved_paths: list[ConditionPath] = []
        for path in self.any_of:
            unresolved_scopes: list[ConditionScope] = []
            path_rejected = False
            for scope in path.all_of:
                unresolved_alternatives: list[ConditionAlternative] = []
                scope_satisfied = False
                for alternative in scope.alternatives:
                    result = alternative.resolve(context, resource_arn)
                    if result == ConditionResult.TRUE:
                        scope_satisfied = True
                        break
                    if result == ConditionResult.UNKNOWN:
                        unresolved_alternatives.append(alternative)

                if scope_satisfied:
                    continue
                if not unresolved_alternatives:
                    path_rejected = True
                    break
                unresolved_scopes.append(
                    scope.model_copy(
                        update={"alternatives": tuple(unresolved_alternatives)}
                    )
                )

            if path_rejected:
                continue
            if not unresolved_scopes:
                return type(self).empty()
            unresolved_paths.append(
                path.model_copy(update={"all_of": tuple(unresolved_scopes)})
            )

        if not unresolved_paths:
            return None
        return type(self)(any_of=tuple(unresolved_paths))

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
    seen: set[str] = set()
    for item in evidence:
        key = item.to_json()
        if key in seen:
            continue
        seen.add(key)
        result = result.require(item)
    return result


def alternative_condition_evidence(
    evidence: Iterable[ConditionEvidence],
) -> ConditionEvidence:
    """Combine alternative authorization sources, including unconditional ones."""
    items_by_key: dict[str, ConditionEvidence] = {}
    for item in evidence:
        items_by_key.setdefault(item.to_json(), item)
    items = tuple(items_by_key.values())
    if not items or any(not item for item in items):
        return EMPTY_CONDITION_EVIDENCE
    result = items[0]
    return result.alternative(*items[1:])
