-- Phase 47: bound cross-account S3 identity routes with bucket-policy delegation.
-- __OPENHOUND_TRANSFORM_SECTION__:policy_target_matching
-- An identity policy alone cannot authorize cross-account S3 access: the
-- destination bucket policy must also delegate access to the principal or its
-- account. This phase finds bucket-policy Allows that could provide that
-- delegation before phase 50 expands identity-policy Resource selectors. These
-- are candidate routes only; the S3 evaluator still checks the complete bucket
-- policy, conditions, and public-access controls.

-- This query enumerates modeled S3 actions and their evaluation/graph targets.
-- It uses policy_resources, action_resource_types, and synthetic target mappings.
-- Each output row represents one action/evaluation target/graph target tuple.
-- When evaluating access, targets are candidates only; no policy decision occurs here.
-- These rows are used later by S3 resource-policy target matching.
CREATE
OR REPLACE TEMP VIEW s3_policy_targets AS
SELECT DISTINCT
    actions.action,
    targets.arn AS evaluation_arn,
    coalesce(evaluation.output_arn, targets.arn) AS resource_arn,
    targets.owning_account_id AS resource_account_id,
    coalesce(evaluation.output_resource_type, targets.resource_type)
        AS resource_type
FROM policy_resources targets
JOIN __SCHEMA__.action_resource_types actions
  ON actions.resource_type = targets.resource_type
 AND (
     targets.evaluation_action IS NULL
     OR targets.evaluation_action = actions.action
 )
LEFT JOIN evaluation_policy_resources evaluation
  ON evaluation.arn = targets.arn
 AND evaluation.evaluation_action IS NOT DISTINCT FROM targets.evaluation_action
WHERE targets.service = 's3';

-- This query pairs Allow bucket-policy statements with compatible S3 targets.
-- It uses resource_policy_statements and s3_policy_targets.
-- Each output row represents one resource-policy statement/target pair before selector matching.
-- These rows are used later by s3_policy_action_target_matches.
CREATE
OR REPLACE TEMP VIEW s3_policy_candidate_statements AS
SELECT
    targets.action,
    targets.evaluation_arn,
    targets.resource_arn,
    targets.resource_account_id,
    targets.resource_type,
    targets.action AS candidate_action,
    targets.evaluation_arn AS candidate_resource_arn,
    statements.statement_id AS constraint_statement_id,
    statements.policy_resource_arn,
    statements.principal_json,
    json_extract(statements.statement_json, '$.NotPrincipal')
        AS not_principal_json,
    statements.condition,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_condition_variables,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM __SCHEMA__.resource_policy_statements statements
JOIN s3_policy_targets targets
  ON statements.resource_type = 's3:bucket'
 AND (
     targets.evaluation_arn = statements.policy_resource_arn
     OR starts_with(
         targets.evaluation_arn,
         statements.policy_resource_arn || '/'
     )
 )
WHERE statements.effect = 'Allow';

-- This query applies Action/NotAction before principal-specific context exists.
-- It uses S3 candidate pairs and normalized resource-policy action selectors.
-- Each output row represents one action-matched Allow statement/evaluation target.
-- These rows are used later by principal selector expansion and direct-policy candidates.
CREATE
OR REPLACE TABLE s3_policy_action_target_matches AS
SELECT
    candidates.action,
    candidates.evaluation_arn,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.candidate_action,
    candidates.candidate_resource_arn,
    candidates.constraint_statement_id,
    candidates.policy_resource_arn,
    candidates.principal_json,
    candidates.not_principal_json,
    candidates.condition,
    candidates.policy_version,
    candidates.has_resource_variables,
    candidates.has_condition_variables,
    candidates.has_action,
    candidates.has_not_action,
    candidates.has_resource,
    candidates.has_not_resource
FROM s3_policy_candidate_statements candidates
WHERE policy_action_selectors_match(
    candidates.constraint_statement_id,
    candidates.candidate_action,
    candidates.has_action,
    candidates.has_not_action,
    '__SCHEMA__.resource_policy_action_patterns',
    '__SCHEMA__.resource_policy_not_action_patterns'
);

-- This query normalizes Principal and NotPrincipal AWS selectors for matched S3 statements.
-- It uses matched S3 statements and their principal JSON.
-- Each output row represents one statement/principal selector in the corresponding view.
-- These rows are used later by Cross-account eligibility and direct-policy principal expansion.
CREATE
OR REPLACE TEMP VIEW s3_policy_principal_selectors AS
SELECT
    statements.constraint_statement_id AS statement_id,
    json_extract_string(selectors.value, '$') AS principal_selector
FROM s3_policy_action_target_matches statements,
json_each(
    CASE
        WHEN json_type(statements.principal_json) = 'VARCHAR'
            THEN json_array(statements.principal_json)
        WHEN json_type(statements.principal_json, '$.AWS') = 'ARRAY'
            THEN json_extract(statements.principal_json, '$.AWS')
        WHEN coalesce(
            json_type(statements.principal_json, '$.AWS'),
            'NULL'
        ) != 'NULL'
            THEN json_array(json_extract(statements.principal_json, '$.AWS'))
        ELSE '[]'::JSON
    END
) selectors;

-- This query normalizes NotPrincipal AWS selectors for matched S3 statements.
-- Each output row represents one statement/NotPrincipal selector.
-- These rows are used later by Cross-account eligibility and direct-policy principal expansion.
CREATE
OR REPLACE TEMP VIEW s3_policy_not_principal_selectors AS
SELECT
    statements.constraint_statement_id AS statement_id,
    json_extract_string(selectors.value, '$') AS principal_selector
FROM s3_policy_action_target_matches statements,
json_each(
    CASE
        WHEN json_type(statements.not_principal_json) = 'VARCHAR'
            THEN json_array(statements.not_principal_json)
        WHEN json_type(statements.not_principal_json, '$.AWS') = 'ARRAY'
            THEN json_extract(statements.not_principal_json, '$.AWS')
        WHEN coalesce(
            json_type(statements.not_principal_json, '$.AWS'),
            'NULL'
        ) != 'NULL'
            THEN json_array(
                json_extract(statements.not_principal_json, '$.AWS')
            )
        ELSE '[]'::JSON
    END
) selectors;

-- __OPENHOUND_TRANSFORM_SECTION__:possible_allow_targets
-- This query rejects Allow statements whose static Resource selector cannot
-- authorize the target before expanding their Principal selector.
-- It uses action-matched S3 policy targets and normalized resource selectors.
-- Each output row represents one possibly applicable Allow statement/evaluation target.
-- When evaluating access, variable selectors remain possible for Python evaluation.
-- These rows are used later by Cross-account principal eligibility expansion.
CREATE
OR REPLACE TEMP TABLE s3_policy_possible_allow_targets AS
SELECT
    statements.action,
    statements.evaluation_arn,
    statements.resource_arn,
    statements.resource_account_id,
    statements.resource_type,
    statements.constraint_statement_id
FROM s3_policy_action_target_matches statements
WHERE resource_policy_selector_result(
    statements.constraint_statement_id,
    statements.candidate_resource_arn,
    statements.has_resource_variables,
    statements.has_resource,
    statements.has_not_resource,
    '__SCHEMA__.resource_policy_resource_patterns',
    '__SCHEMA__.resource_policy_not_resource_patterns'
) IS NOT FALSE;

-- __OPENHOUND_TRANSFORM_SECTION__:principal_allow_routes
-- This query collapses possible S3 policy targets into the supported AWS
-- Principal selector routes before identity statements are expanded.
-- It uses possible Allow targets and normalized Principal selectors.
-- Each output row represents one target and exact principal/account/wildcard route.
-- When evaluating access, these routes prove only that an Allow remains possible.
-- These rows are used later by Cross-account S3 identity selector matching in phase 50.
CREATE
OR REPLACE TEMP TABLE s3_policy_exact_principal_allow_targets AS
SELECT DISTINCT
    targets.action,
    targets.evaluation_arn,
    targets.resource_account_id,
    targets.resource_type,
    selectors.principal_selector AS principal_arn
FROM s3_policy_possible_allow_targets targets
JOIN s3_policy_principal_selectors selectors
  ON selectors.statement_id = targets.constraint_statement_id
WHERE strpos(selectors.principal_selector, ':user/') > 0
   OR strpos(selectors.principal_selector, ':role/') > 0;

CREATE
OR REPLACE TEMP TABLE s3_policy_account_principal_allow_targets AS
SELECT DISTINCT
    targets.action,
    targets.evaluation_arn,
    targets.resource_account_id,
    targets.resource_type,
    CASE
        WHEN regexp_full_match(
            selectors.principal_selector,
            '[0-9]{12}'
        ) THEN selectors.principal_selector
        WHEN ends_with(selectors.principal_selector, ':root')
            THEN split_part(selectors.principal_selector, ':', 5)
    END AS principal_account_id
FROM s3_policy_possible_allow_targets targets
JOIN s3_policy_principal_selectors selectors
  ON selectors.statement_id = targets.constraint_statement_id
WHERE regexp_full_match(selectors.principal_selector, '[0-9]{12}')
   OR ends_with(selectors.principal_selector, ':root');

CREATE
OR REPLACE TEMP TABLE s3_policy_wildcard_principal_allow_targets AS
SELECT DISTINCT
    targets.action,
    targets.evaluation_arn,
    targets.resource_account_id,
    targets.resource_type
FROM s3_policy_possible_allow_targets targets
WHERE EXISTS (
    SELECT 1
    FROM s3_policy_principal_selectors selectors
    WHERE selectors.statement_id = targets.constraint_statement_id
      AND selectors.principal_selector = '*'
);

CREATE
OR REPLACE TEMP TABLE s3_policy_not_principal_allow_targets AS
SELECT DISTINCT
    targets.action,
    targets.evaluation_arn,
    targets.resource_account_id,
    targets.resource_type,
    targets.constraint_statement_id
FROM s3_policy_possible_allow_targets targets
WHERE NOT EXISTS (
    SELECT 1
    FROM s3_policy_principal_selectors selectors
    WHERE selectors.statement_id = targets.constraint_statement_id
)
  AND EXISTS (
      SELECT 1
      FROM s3_policy_not_principal_selectors selectors
      WHERE selectors.statement_id = targets.constraint_statement_id
  );
