-- Deduplication and sorting see at most one statement batch and its actions.
INSERT INTO __SCHEMA__.identity_statement_action_routes
WITH modeled_actions AS (
    SELECT DISTINCT action
    FROM __SCHEMA__.action_resource_types
), matched_actions AS (
    -- Match positive patterns before joining statements. A correlated selector
    -- macro over statements CROSS JOIN actions buffers every candidate pair,
    -- including the many pairs that are immediately rejected.
    SELECT patterns.statement_id, actions.action
    FROM action_patterns patterns
    SEMI JOIN identity_action_statement_batch batch USING (statement_id)
    JOIN modeled_actions actions
      ON lower(actions.action) GLOB lower(patterns.action_pattern)

    UNION

    SELECT statements.statement_id, actions.action
    FROM identity_action_statement_batch statements
    CROSS JOIN modeled_actions actions
    ANTI JOIN (
        SELECT patterns.statement_id, actions.action
        FROM not_action_patterns patterns
        SEMI JOIN identity_action_statement_batch batch USING (statement_id)
        JOIN modeled_actions actions
          ON lower(actions.action) GLOB lower(patterns.not_action_pattern)
    ) excluded
      ON excluded.statement_id = statements.statement_id
     AND excluded.action = actions.action
    WHERE statements.has_not_action
)
SELECT DISTINCT
    statements.statement_id,
    selectors.selector_id,
    selector_programs.selector_mode,
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    matches.action
FROM identity_action_statement_batch statements
JOIN __SCHEMA__.identity_statement_selectors selectors USING (statement_id)
JOIN __SCHEMA__.identity_resource_selector_programs selector_programs
  USING (selector_id)
JOIN matched_actions matches USING (statement_id)
WHERE statements.policy_eval_type = 'identity'
  AND statements.effect = 'Allow'
ORDER BY principal_account_id, principal_arn, action, statement_id;

