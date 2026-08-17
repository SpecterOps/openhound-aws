-- Direct authorization sources must still obey applicable resource-policy
-- Denies. This phase matches each direct request against Deny statements owned
-- by its policy resource. It first filters by action and Principal, restores
-- the request context, and then checks Resource/NotResource. The original Allow
-- statement is also retained so its condition can be evaluated with any
-- independently matching Denies in the following phase-65 queries.

-- This query deduplicates the policy targets that require resource-policy Deny checks.
-- It uses direct_grant_requests.
-- Each output row represents one policy resource/action/evaluation-resource target.
-- These rows are used later by direct_resource_policy_deny_candidate_pairs.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_deny_request_targets AS
SELECT DISTINCT
    policy_resource_arn,
    action,
    evaluation_arn
FROM direct_grant_requests;

-- This query keeps only Denies that can apply to a collected IAM user or role.
-- It uses normalized resource-policy statements and principal patterns.
-- Each output row represents one IAM-relevant resource-policy Deny statement.
-- When evaluating access, exact users/roles, account delegation, wildcard principals,
-- and NotPrincipal can constrain IAM requests; positive service-only and
-- federated-only selectors cannot select a collected IAM request.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_deny_statements AS
SELECT
    statements.statement_id,
    statements.policy_resource_arn,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_condition_variables,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM __SCHEMA__.resource_policy_statements statements
WHERE statements.effect = 'Deny'
  AND (
      EXISTS (
          SELECT 1
          FROM __SCHEMA__.resource_policy_principal_patterns patterns
          WHERE patterns.statement_id = statements.statement_id
            AND (
                patterns.principal_pattern = '*'
                OR strpos(patterns.principal_pattern, ':user/') > 0
                OR strpos(patterns.principal_pattern, ':role/') > 0
                OR regexp_full_match(
                    patterns.principal_pattern,
                    '[0-9]{12}'
                )
                OR ends_with(patterns.principal_pattern, ':root')
            )
      )
      OR EXISTS (
          SELECT 1
          FROM __SCHEMA__.resource_policy_not_principal_patterns patterns
          WHERE patterns.statement_id = statements.statement_id
      )
  );

-- This query pairs distinct direct targets with IAM-relevant Denies.
-- It uses direct request targets and filtered resource-policy Denies.
-- Each output row represents one target/resource-policy-Deny pair before selector matching.
-- These rows are used later by direct_resource_policy_deny_target_matches.
CREATE
OR REPLACE TEMP VIEW direct_resource_policy_deny_candidate_pairs AS
SELECT
    targets.policy_resource_arn,
    targets.action,
    targets.evaluation_arn,
    targets.action AS candidate_action,
    targets.evaluation_arn AS candidate_resource_arn,
    statements.statement_id AS constraint_statement_id,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_condition_variables,
    statements.has_action,
    statements.has_not_action,
    (
        statements.has_resource
        OR (
            NOT statements.has_resource
            AND NOT statements.has_not_resource
        )
    ) AS has_resource,
    statements.has_not_resource
FROM direct_resource_policy_deny_request_targets targets
JOIN direct_resource_policy_deny_statements statements
  ON statements.policy_resource_arn = targets.policy_resource_arn;

-- This query matches resource-policy Deny actions before request context exists.
-- It uses Target/Deny pairs plus normalized action patterns.
-- Each output row represents one target/action-matching resource-policy Deny.
-- These rows are used later by direct_resource_policy_deny_matches.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_deny_action_target_matches AS
SELECT
    policy_resource_arn,
    action,
    evaluation_arn,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_condition_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource
FROM direct_resource_policy_deny_candidate_pairs candidates
WHERE policy_action_selectors_match(
    candidates.constraint_statement_id,
    candidates.candidate_action,
    candidates.has_action,
    candidates.has_not_action,
    '__SCHEMA__.resource_policy_action_patterns',
    '__SCHEMA__.resource_policy_not_action_patterns'
);

DROP VIEW direct_resource_policy_deny_candidate_pairs;
DROP TABLE direct_resource_policy_deny_request_targets;
DROP TABLE direct_resource_policy_deny_statements;

-- This query expands matched Denies only to requests selected by their Principal.
-- It uses Target-grain Deny matches, direct requests, and principal patterns.
-- Each output row represents one request/matching resource-policy Deny.
-- These rows are used later by direct_resource_policy_matches.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_deny_principal_matches AS
WITH exact_principal_matches AS (
    SELECT
        requests.request_id,
        matches.constraint_statement_id AS statement_id
    FROM direct_resource_policy_deny_action_target_matches matches
    JOIN __SCHEMA__.resource_policy_principal_patterns patterns
      ON patterns.statement_id = matches.constraint_statement_id
     AND (
         strpos(patterns.principal_pattern, ':user/') > 0
         OR strpos(patterns.principal_pattern, ':role/') > 0
     )
    JOIN direct_grant_requests requests
      ON requests.policy_resource_arn = matches.policy_resource_arn
     AND requests.action = matches.action
     AND requests.evaluation_arn = matches.evaluation_arn
     AND requests.principal_arn = patterns.principal_pattern
), account_principal_matches AS (
    SELECT
        requests.request_id,
        matches.constraint_statement_id AS statement_id
    FROM direct_resource_policy_deny_action_target_matches matches
    JOIN __SCHEMA__.resource_policy_principal_patterns patterns
      ON patterns.statement_id = matches.constraint_statement_id
     AND (
         regexp_full_match(patterns.principal_pattern, '[0-9]{12}')
         OR ends_with(patterns.principal_pattern, ':root')
     )
    JOIN direct_grant_requests requests
      ON requests.policy_resource_arn = matches.policy_resource_arn
     AND requests.action = matches.action
     AND requests.evaluation_arn = matches.evaluation_arn
     AND requests.principal_account_id = CASE
         WHEN ends_with(patterns.principal_pattern, ':root')
             THEN split_part(patterns.principal_pattern, ':', 5)
         ELSE patterns.principal_pattern
     END
), wildcard_principal_matches AS (
    SELECT
        requests.request_id,
        matches.constraint_statement_id AS statement_id
    FROM direct_resource_policy_deny_action_target_matches matches
    JOIN __SCHEMA__.resource_policy_principal_patterns patterns
      ON patterns.statement_id = matches.constraint_statement_id
     AND patterns.principal_pattern = '*'
    JOIN direct_grant_requests requests
      ON requests.policy_resource_arn = matches.policy_resource_arn
     AND requests.action = matches.action
     AND requests.evaluation_arn = matches.evaluation_arn
), not_principal_matches AS (
    SELECT
        requests.request_id,
        matches.constraint_statement_id AS statement_id
    FROM direct_resource_policy_deny_action_target_matches matches
    JOIN direct_grant_requests requests
      ON requests.policy_resource_arn = matches.policy_resource_arn
     AND requests.action = matches.action
     AND requests.evaluation_arn = matches.evaluation_arn
    WHERE NOT EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_principal_patterns patterns
        WHERE patterns.statement_id = matches.constraint_statement_id
    )
      AND EXISTS (
          SELECT 1
          FROM __SCHEMA__.resource_policy_not_principal_patterns patterns
          WHERE patterns.statement_id = matches.constraint_statement_id
      )
      AND NOT EXISTS (
          SELECT 1
          FROM __SCHEMA__.resource_policy_not_principal_patterns patterns
          WHERE patterns.statement_id = matches.constraint_statement_id
            AND matches_aws_principal_selector(
                requests.principal_arn,
                requests.principal_account_id,
                patterns.not_principal_pattern
            )
      )
), request_statements AS (
    SELECT request_id, statement_id
    FROM exact_principal_matches

    UNION

    SELECT request_id, statement_id
    FROM account_principal_matches

    UNION

    SELECT request_id, statement_id
    FROM wildcard_principal_matches

    UNION

    SELECT request_id, statement_id
    FROM not_principal_matches
)
SELECT
    request_id,
    statement_id
FROM request_statements;

DROP TABLE direct_resource_policy_deny_action_target_matches;

-- This query restores request context after principal selector matching.
-- It uses principal-matched Denies, direct requests, and statement metadata.
-- Each output row represents one request/Deny pair before resource matching.
-- These rows are used later by direct_resource_policy_deny_matches.
CREATE
OR REPLACE TEMP VIEW direct_resource_policy_deny_request_pairs AS
SELECT
    requests.request_id,
    requests.principal_arn,
    requests.principal_account_id,
    requests.action,
    requests.resource_arn,
    requests.resource_account_id,
    requests.resource_type,
    requests.action AS candidate_action,
    requests.evaluation_arn AS candidate_resource_arn,
    statements.policy_eval_type AS evaluation_type,
    statements.policy_resource_arn AS evaluation_scope,
    statements.statement_id,
    statements.statement_id AS policy_identifier,
    statements.effect,
    statements.condition,
    statements.statement_id AS constraint_statement_id,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_condition_variables,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM direct_resource_policy_deny_principal_matches matches
JOIN direct_grant_requests requests
  ON requests.request_id = matches.request_id
JOIN __SCHEMA__.resource_policy_statements statements
  ON statements.statement_id = matches.statement_id;

-- This query resolves Deny Resource/NotResource selectors with request context.
-- It uses principal-matched request pairs and normalized policy selectors.
-- Each output row represents one request/matching resource-policy Deny.
-- These rows are used later by direct_resource_policy_matches.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_deny_matches AS
WITH resolutions AS (
    SELECT
        pairs.request_id,
        pairs.principal_arn,
        pairs.principal_account_id,
        pairs.action,
        pairs.resource_arn,
        pairs.resource_account_id,
        pairs.resource_type,
        pairs.evaluation_type,
        pairs.evaluation_scope,
        pairs.statement_id,
        pairs.policy_identifier,
        pairs.effect,
        pairs.condition,
        pairs.has_resource_variables,
        pairs.has_condition_variables,
        resource_policy_selector_result(
            pairs.constraint_statement_id,
            pairs.candidate_resource_arn,
            pairs.has_resource_variables,
            pairs.has_resource,
            pairs.has_not_resource,
            '__SCHEMA__.resource_policy_resource_patterns',
            '__SCHEMA__.resource_policy_not_resource_patterns'
        ) AS resource_selector_result
    FROM direct_resource_policy_deny_request_pairs pairs
)
SELECT
    request_id,
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    evaluation_type,
    evaluation_scope,
    statement_id,
    policy_identifier,
    effect,
    condition,
    has_resource_variables,
    has_condition_variables,
    resource_selector_result
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

DROP VIEW direct_resource_policy_deny_request_pairs;
DROP TABLE direct_resource_policy_deny_principal_matches;

-- This query combines originating Allows with independently matched Denies.
-- It uses the phase-55/56 source map and matched resource-policy Denies.
-- Each output row represents one request/applicable resource-policy statement.
-- When evaluating access, source Allows already passed selector matching when their
-- request was created, so only their conditions need evaluation here.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_matches AS
SELECT
    requests.request_id,
    requests.principal_arn,
    requests.principal_account_id,
    requests.action,
    requests.resource_arn,
    requests.resource_account_id,
    requests.resource_type,
    statements.policy_eval_type AS evaluation_type,
    statements.policy_resource_arn AS evaluation_scope,
    statements.statement_id,
    statements.statement_id AS policy_identifier,
    statements.effect,
    statements.condition,
    statements.has_resource_variables,
    statements.has_condition_variables,
    sources.source_selector_result AS resource_selector_result
FROM direct_grant_requests requests
JOIN direct_resource_policy_request_sources sources
  ON sources.request_id = requests.request_id
JOIN __SCHEMA__.resource_policy_statements statements
  ON statements.statement_id = sources.source_statement_id

UNION ALL

SELECT
    matches.request_id,
    matches.principal_arn,
    matches.principal_account_id,
    matches.action,
    matches.resource_arn,
    matches.resource_account_id,
    matches.resource_type,
    matches.evaluation_type,
    matches.evaluation_scope,
    matches.statement_id,
    matches.policy_identifier,
    matches.effect,
    matches.condition,
    matches.has_resource_variables,
    matches.has_condition_variables,
    matches.resource_selector_result
FROM direct_resource_policy_deny_matches matches;

DROP TABLE direct_resource_policy_deny_matches;
DROP TABLE direct_resource_policy_request_sources;
