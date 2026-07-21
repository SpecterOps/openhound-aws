import json

from pydantic import ValidationError

from openhound_aws.statements import ConditionResult, EvaluationContext, Statement


def merge_condition_evidence(*values: str) -> str:
    """Merge JSON condition evidence without dropping distinct entries."""
    evidence: list[object] = []
    seen: set[str] = set()
    for value in values:
        if not value:
            continue
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            parsed = value

        for item in parsed if isinstance(parsed, list) else [parsed]:
            serialized = json.dumps(item, sort_keys=True)
            if serialized in seen:
                continue
            seen.add(serialized)
            evidence.append(item)
    return json.dumps(evidence) if evidence else ""


def condition_evidence_allows(
    conditions: str,
    context: EvaluationContext,
) -> bool:
    """Reject condition evidence only when every alternative is false."""
    if not conditions:
        return True
    try:
        scopes = json.loads(conditions)
    except (json.JSONDecodeError, TypeError):
        return True
    if not isinstance(scopes, list):
        return True

    for scope in scopes:
        alternatives = scope.get("alternatives", []) if isinstance(scope, dict) else []
        if not alternatives:
            continue
        possible = False
        for alternative in alternatives:
            condition = (
                alternative.get("condition") if isinstance(alternative, dict) else None
            )
            if not isinstance(condition, dict):
                possible = True
                break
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
                possible = True
                break
            if statement.evaluate_conditions(context) != ConditionResult.FALSE:
                possible = True
                break
        if not possible:
            return False
    return True
