-- An account can inherit SCPs or RCPs from several attachment scopes, such as
-- the organization root and nested organizational units. Policies attached at
-- the same scope are combined as alternatives, while every inherited scope must
-- permit the request. This phase records those scopes and detects the common
-- unconditional Action:* Resource:* Allow baseline so later phases can skip
-- redundant Allow rows without changing Deny behavior.

-- This query records every effective SCP/RCP attachment scope and whether one
-- static statement already supplies the scope's universal Allow baseline.
-- It uses effective organization-policy accounts, normalized statements, and
-- normalized selector patterns.
-- Each output row represents one evaluation-type/account/attachment-scope row.
-- When evaluating access, only an unconditional, static Action:* Resource:* Allow is a
-- known baseline. Conditional and variable-bearing Allows still require normal
-- statement evaluation.
CREATE
OR REPLACE TEMP TABLE organization_policy_scope_metadata AS
WITH required_scopes AS (
    SELECT DISTINCT
        policies.policy_eval_type,
        policies.target_account_id,
        policies.attachment_target_id
    FROM __SCHEMA__.effective_organization_policy_accounts policies
    WHERE policies.policy_eval_type IN ('scp', 'rcp')
      AND policies.policy_document IS NOT NULL
), statement_summaries AS (
    SELECT
        statements.policy_eval_type,
        statements.target_account_id,
        statements.attachment_target_id,
        bool_or(
            statements.effect = 'Allow'
            AND statements.condition IS NULL
            AND NOT statements.has_resource_variables
            AND statements.has_action
            AND NOT statements.has_not_action
            AND statements.has_resource
            AND NOT statements.has_not_resource
            AND EXISTS (
                SELECT 1
                FROM organization_action_patterns patterns
                WHERE patterns.statement_id = statements.statement_id
                  AND patterns.action_pattern = '*'
            )
            AND EXISTS (
                SELECT 1
                FROM organization_resource_patterns patterns
                WHERE patterns.statement_id = statements.statement_id
                  AND patterns.resource_pattern = '*'
            )
        ) AS has_unconditional_universal_allow,
        bool_or(statements.effect = 'Deny') AS has_deny_statements
    FROM __SCHEMA__.organization_policy_statements statements
    GROUP BY
        statements.policy_eval_type,
        statements.target_account_id,
        statements.attachment_target_id
)
SELECT
    scopes.policy_eval_type,
    scopes.target_account_id,
    scopes.attachment_target_id,
    coalesce(
        summaries.has_unconditional_universal_allow,
        FALSE
    ) AS has_unconditional_universal_allow,
    coalesce(summaries.has_deny_statements, FALSE) AS has_deny_statements,
    (
        NOT coalesce(
            summaries.has_unconditional_universal_allow,
            FALSE
        )
        OR coalesce(summaries.has_deny_statements, FALSE)
    ) AS requires_statement_evaluation,
    (
        coalesce(
            summaries.has_unconditional_universal_allow,
            FALSE
        )
        AND NOT coalesce(summaries.has_deny_statements, FALSE)
    ) AS is_neutral_scope
FROM required_scopes scopes
LEFT JOIN statement_summaries summaries
  ON summaries.policy_eval_type = scopes.policy_eval_type
 AND summaries.target_account_id = scopes.target_account_id
 AND summaries.attachment_target_id = scopes.attachment_target_id;

-- This query provides account-grain counts used by both SCP and RCP decisions.
-- Each output row represents one evaluation-type/target-account row.
CREATE
OR REPLACE TEMP TABLE organization_policy_scope_requirements AS
SELECT
    scopes.policy_eval_type,
    scopes.target_account_id,
    count(*) AS required_scope_count,
    count(*) FILTER (
        WHERE NOT scopes.has_unconditional_universal_allow
    ) AS nonbaseline_scope_count,
    count(*) FILTER (
        WHERE scopes.is_neutral_scope
    ) AS neutral_scope_count,
    count(*) FILTER (
        WHERE scopes.requires_statement_evaluation
    ) AS evaluation_scope_count
FROM organization_policy_scope_metadata scopes
GROUP BY
    scopes.policy_eval_type,
    scopes.target_account_id;

-- This query retains only statements that can still affect a scope decision.
-- Each output row represents one organization-policy statement per effective scope/account.
-- When evaluating access, a known baseline makes every Allow in that scope redundant;
-- Denies remain fully evaluated. Scopes without a baseline retain every
-- statement so union-within-scope semantics are unchanged.
CREATE
OR REPLACE TEMP TABLE organization_policy_evaluation_statements AS
SELECT
    statements.statement_id,
    statements.organization_id,
    statements.policy_eval_type,
    statements.target_account_id,
    statements.attachment_target_id,
    statements.policy_id,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_condition_variables,
    statements.statement_json,
    statements.effect,
    statements.condition,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM __SCHEMA__.organization_policy_statements statements
WHERE EXISTS (
    SELECT 1
    FROM organization_policy_scope_metadata scopes
    WHERE scopes.policy_eval_type = statements.policy_eval_type
      AND scopes.target_account_id = statements.target_account_id
      AND scopes.attachment_target_id = statements.attachment_target_id
      AND scopes.requires_statement_evaluation
      AND (
          NOT scopes.has_unconditional_universal_allow
          OR statements.effect = 'Deny'
      )
);

DROP TABLE organization_policy_scope_metadata;
