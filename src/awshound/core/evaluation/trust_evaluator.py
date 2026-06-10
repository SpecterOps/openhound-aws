"""Trust-policy evaluation against a candidate principal.

Extracted from :mod:`awshound.core.evaluation.policy_evaluator` so the
top-level module stays under the project's 500-line ceiling. The
function operates on pre-fetched trust documents (the DB-cached path
lives on :class:`PolicyEvaluator` and delegates here).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from awshound.core.evaluation.conditions.statement_resolution import (
    MatchedStatement,
    resolve_matched_statements,
)
from awshound.core.evaluation.policy_variables import PolicyVariableContext
from awshound.core.models.types import TrustCheckResult

if TYPE_CHECKING:
    pass


# Type alias for the trust-policy matchers passed into evaluate_trust_doc.
# A matcher takes (Principal block, target ARN) and returns whether the
# block names the target. Two shapes are used in practice:
#   * trust_principal_matches — matches IAM principal ARNs against AWS.
#   * trust_federated_matches — matches a federation provider ARN against
#                                Federated.
TrustMatchFn = Callable[[object, str], bool]


def evaluate_trust_doc(
    trust_policy_doc: dict[str, Any] | str | None,
    target_arn: str,
    action: str,
    match_fn: TrustMatchFn,
    context_factory: Callable[[], PolicyVariableContext] | None = None,
) -> TrustCheckResult:
    """Evaluate a pre-fetched trust policy document against a candidate principal.

    Routes condition resolution through the shared
    :func:`resolve_matched_statements` helper. The optional
    ``context_factory`` is invoked lazily by the resolver only when a
    matched statement has a Condition to resolve — most trust
    statements are unconditional principal matches, so the
    two-DB-lookup cost of ``get_policy_variable_context`` is avoided
    on the hot path.

    When ``context_factory`` is None a blank context is used. Under
    attacker bias this yields ``trusted=True`` with the full condition
    residual carried on every matching statement.
    """
    if not trust_policy_doc:
        return TrustCheckResult(trusted=False)
    if isinstance(trust_policy_doc, str):
        trust_policy_doc = json.loads(trust_policy_doc)

    matched_allows: list[MatchedStatement] = []
    action_lower = action.lower()
    for idx, statement in enumerate(trust_policy_doc.get("Statement", [])):
        if statement.get("Effect") != "Allow":
            continue
        stmt_actions = statement.get("Action", [])
        if isinstance(stmt_actions, str):
            stmt_actions = [stmt_actions]
        if not any(a.lower() in (action_lower, "sts:*", "*") for a in stmt_actions):
            continue
        principal_block = statement.get("Principal", {})
        if not match_fn(principal_block, target_arn):
            continue
        matched_allows.append(
            MatchedStatement(
                condition=statement.get("Condition"),
                source=f"trust/{idx}",
            )
        )

    if not matched_allows:
        return TrustCheckResult(trusted=False)

    factory = context_factory if context_factory is not None else PolicyVariableContext
    resolution = resolve_matched_statements(matched_allows, [], factory)
    return TrustCheckResult(
        trusted=resolution.allowed,
        conditions=resolution.conditions,
    )
