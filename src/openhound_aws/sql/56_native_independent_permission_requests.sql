-- Phase 56: build requests whose authorization does not originate from an
-- identity-policy Allow. Non-S3 resource-policy Allows and KMS grants enter the
-- generic Rust evaluator through one compact temporary relation. S3 policy and
-- ACL candidates stay in the phase-55 tables until bounded S3 conversion input
-- is built in phase 105.

-- This query enumerates non-S3 resource-model actions and their policy targets.
-- It uses policy_resources, modeled action/resource pairs, and action ownership.
-- Each output row represents one action/evaluation target/graph target tuple.
-- These rows are used later by direct resource-policy statement matching.
CREATE
OR REPLACE TEMP VIEW direct_resource_policy_targets AS
SELECT DISTINCT
    actions.action,
    targets.arn AS evaluation_arn,
    targets.arn AS resource_arn,
    targets.owning_account_id AS resource_account_id,
    targets.resource_type
FROM policy_resources targets
JOIN __SCHEMA__.action_resource_types actions
  ON actions.resource_type = targets.resource_type
WHERE targets.resource_type IN (
    'iam:role',
    'kms:key',
    'lambda:function'
)
  AND (
      targets.evaluation_action IS NULL
      OR targets.evaluation_action = actions.action
  )
  AND EXISTS (
      SELECT 1
      FROM __SCHEMA__.action_routes routes
      WHERE routes.action = actions.action
        AND routes.accepts_resource_policy
  );

-- This query pairs resource-policy Allows with compatible direct-grant targets.
-- It uses normalized resource-policy statements and direct policy targets.
-- Each output row represents one Allow statement/target pair before selector evaluation.
-- These rows are used later by direct_resource_policy_action_target_matches.
CREATE
OR REPLACE TEMP VIEW direct_resource_policy_candidate_statements AS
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
    statements.condition,
    statements.policy_version,
    statements.has_resource_variables,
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
FROM __SCHEMA__.resource_policy_statements statements
JOIN direct_resource_policy_targets targets
  ON targets.evaluation_arn = statements.policy_resource_arn
WHERE statements.effect = 'Allow';

-- This query applies Action/NotAction before principal-specific context exists.
-- It uses direct Allow/target pairs and normalized action selectors.
-- Each output row represents one action-matched Allow statement/target.
-- These rows are used later by Exact and broad principal expansion.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_action_target_matches AS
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
    candidates.condition,
    candidates.policy_version,
    candidates.has_resource_variables,
    candidates.has_action,
    candidates.has_not_action,
    candidates.has_resource,
    candidates.has_not_resource
FROM direct_resource_policy_candidate_statements candidates
WHERE policy_action_selectors_match(
    candidates.constraint_statement_id,
    candidates.candidate_action,
    candidates.has_action,
    candidates.has_not_action,
    '__SCHEMA__.resource_policy_action_patterns',
    '__SCHEMA__.resource_policy_not_action_patterns'
);

-- The action-matched relation contains all fields needed by principal expansion.
DROP VIEW direct_resource_policy_candidate_statements;
DROP VIEW direct_resource_policy_targets;

-- This query expands exact IAM user and role principals named by direct policies,
-- plus every collected principal in an explicitly named account-root delegation.
-- It uses matched Allow statements, normalized principals, and principal context.
-- Each output row represents one source Allow/request-grain resource-policy authorization source.
-- Direct role-ARN grants require boundary Allow; direct user-ARN grants use
-- deny-only boundary behavior. Account-root role trust requires identity and
-- boundary authorization rather than inheriting a direct user's exception.
-- These rows feed the native independent-request relation below.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_principal_candidates AS
WITH exact_requests AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        matches.action,
        matches.resource_arn,
        matches.resource_account_id,
        matches.resource_type,
        -- A direct user-ARN grant bypasses implicit boundary denies; a direct
        -- role-ARN grant still needs its boundary Allow, including role trusts.
        CASE
            WHEN principals.principal_type = 'AssumedRole' THEN 'require_allow'
            ELSE 'deny_only'
        END::VARCHAR AS boundary_mode,
        matches.evaluation_arn,
        matches.policy_resource_arn,
        TRUE AS resource_has_policy,
        matches.constraint_statement_id AS source_statement_id,
        matches.candidate_action,
        matches.candidate_resource_arn,
        matches.constraint_statement_id,
        matches.policy_version,
        matches.has_resource_variables,
        matches.has_action,
        matches.has_not_action,
        matches.has_resource,
        matches.has_not_resource,
        'exact'::VARCHAR AS principal_selector_shape
    FROM direct_resource_policy_action_target_matches matches
    JOIN __SCHEMA__.resource_policy_principal_patterns selectors
      ON selectors.statement_id = matches.constraint_statement_id
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.principal_arn = selectors.principal_pattern
     AND principals.account_id = matches.resource_account_id
    WHERE strpos(selectors.principal_pattern, '*') = 0
      AND (
          strpos(selectors.principal_pattern, ':user/') > 0
          OR strpos(selectors.principal_pattern, ':role/') > 0
      )
), account_root_requests AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        matches.action,
        matches.resource_arn,
        matches.resource_account_id,
        matches.resource_type,
        CASE
            WHEN matches.resource_type = 'iam:role'
                OR principals.principal_type = 'AssumedRole'
                THEN 'require_allow'
            ELSE 'deny_only'
        END::VARCHAR AS boundary_mode,
        matches.evaluation_arn,
        matches.policy_resource_arn,
        TRUE AS resource_has_policy,
        matches.constraint_statement_id AS source_statement_id,
        matches.candidate_action,
        matches.candidate_resource_arn,
        matches.constraint_statement_id,
        matches.policy_version,
        matches.has_resource_variables,
        matches.has_action,
        matches.has_not_action,
        matches.has_resource,
        matches.has_not_resource,
        'account_root'::VARCHAR AS principal_selector_shape
    FROM direct_resource_policy_action_target_matches matches
    JOIN __SCHEMA__.resource_policy_principal_patterns selectors
      ON selectors.statement_id = matches.constraint_statement_id
    JOIN __SCHEMA__.principal_condition_context principals
      ON matches_aws_principal_selector(
          principals.principal_arn,
          principals.account_id,
          selectors.principal_pattern
      )
    WHERE ends_with(selectors.principal_pattern, ':root')
      -- KMS account-root delegation uses its existing evaluator path.
      AND matches.resource_type != 'kms:key'
), broad_requests AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        matches.action,
        matches.resource_arn,
        matches.resource_account_id,
        matches.resource_type,
        'deny_only'::VARCHAR AS boundary_mode,
        matches.evaluation_arn,
        matches.policy_resource_arn,
        TRUE AS resource_has_policy,
        matches.constraint_statement_id AS source_statement_id,
        matches.candidate_action,
        matches.candidate_resource_arn,
        matches.constraint_statement_id,
        matches.policy_version,
        matches.has_resource_variables,
        matches.has_action,
        matches.has_not_action,
        matches.has_resource,
        matches.has_not_resource,
        'broad'::VARCHAR AS principal_selector_shape
    FROM direct_resource_policy_action_target_matches matches
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.account_id = matches.resource_account_id
    -- AWS-managed keys grant same-account decrypt through their key policy,
    -- without a separate identity Allow. Native evaluation still applies
    -- identity/boundary/Organizations denies and the key's service conditions.
    WHERE (
          matches.resource_type = 'lambda:function'
          OR (
              matches.resource_type = 'kms:key'
              AND matches.action = 'kms:Decrypt'
              AND EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.kms_keys keys
                  WHERE coalesce(json_extract_string(keys.key_metadata, '$.Arn'), keys.arn)
                      = matches.resource_arn
                    AND json_extract_string(keys.key_metadata, '$.KeyManager') = 'AWS'
              )
          )
      )
      AND (
          EXISTS (
              SELECT 1
              FROM __SCHEMA__.resource_policy_principal_patterns selectors
              WHERE selectors.statement_id = matches.constraint_statement_id
                AND selectors.principal_pattern = '*'
          )
          OR (
              NOT EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_principal_patterns selectors
                  WHERE selectors.statement_id = matches.constraint_statement_id
              )
              AND EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_not_principal_patterns selectors
                  WHERE selectors.statement_id = matches.constraint_statement_id
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_not_principal_patterns selectors
                  WHERE selectors.statement_id = matches.constraint_statement_id
                    AND matches_aws_principal_selector(
                        principals.principal_arn,
                        principals.account_id,
                        selectors.not_principal_pattern
                    )
              )
          )
      )
)
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource,
    principal_selector_shape
FROM exact_requests
UNION ALL
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource,
    principal_selector_shape
FROM account_root_requests
UNION ALL
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource,
    principal_selector_shape
FROM broad_requests;

-- This query resolves Resource/NotResource after direct principal expansion.
-- It uses principal-specific direct candidates and normalized policy selectors.
-- Each output row represents one source Allow/request-grain resource-policy authorization source.
-- These rows feed the native independent-request relation below.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_requests AS
WITH resolutions AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        candidates.boundary_mode,
        candidates.evaluation_arn,
        candidates.policy_resource_arn,
        candidates.resource_has_policy,
        candidates.source_statement_id,
        candidates.has_resource_variables,
        candidates.principal_selector_shape,
        resource_policy_selector_result(
            candidates.constraint_statement_id,
            candidates.candidate_resource_arn,
            candidates.has_resource_variables,
            candidates.has_resource,
            candidates.has_not_resource,
            '__SCHEMA__.resource_policy_resource_patterns',
            '__SCHEMA__.resource_policy_not_resource_patterns'
        ) AS resource_selector_result
    FROM direct_resource_policy_principal_candidates candidates
)
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    principal_selector_shape,
    resource_selector_result AS source_selector_result
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

-- Resource selectors are now resolved into direct resource-policy requests.
DROP TABLE direct_resource_policy_action_target_matches;
DROP TABLE direct_resource_policy_principal_candidates;

-- This query expands collected KMS grants into independent authorization requests.
-- It uses KMS key grants and the collected principal inventory.
-- Each output row represents one request per principal/key/modeled grant operation.
-- When evaluating access, grant constraints remain unresolved source evidence; policy
-- and generic ceilings are evaluated in the next phase.
-- These rows feed the native independent-request relation below.
CREATE
OR REPLACE TEMP TABLE kms_grant_requests AS
WITH grant_actions(operation, action) AS (
    VALUES
        ('CreateGrant', 'kms:CreateGrant'),
        ('Decrypt', 'kms:Decrypt'),
        ('Encrypt', 'kms:Encrypt'),
        ('GenerateDataKey', 'kms:GenerateDataKey')
), key_grants AS (
    SELECT
        coalesce(
            json_extract_string(keys.key_metadata, '$.Arn'),
            keys.arn
        ) AS key_arn,
        keys.account_id,
        unnest(json_extract(coalesce(keys.grants, '[]'::JSON), '$[*]')) AS grant
    FROM __SCHEMA__.kms_keys keys
), grant_operations AS MATERIALIZED (
    SELECT
        key_arn,
        account_id,
        json_extract_string(grant, '$.GrantId') AS statement_id,
        json_extract_string(grant, '$.GranteePrincipal') AS grantee,
        CASE WHEN coalesce(json_type(grant, '$.Constraints'), 'NULL') != 'NULL'
             THEN json_extract(grant, '$.Constraints') END AS condition,
        unnest(json_extract_string(grant, '$.Operations[*]')) AS operation
    FROM key_grants
)
SELECT DISTINCT
    principals.principal_arn,
    principals.account_id AS principal_account_id,
    actions.action,
    grants.key_arn AS resource_arn,
    grants.account_id AS resource_account_id,
    'kms:key'::VARCHAR AS resource_type,
    'deny_only'::VARCHAR AS boundary_mode,
    grants.key_arn AS evaluation_arn,
    grants.key_arn AS policy_resource_arn,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_statements statements
        WHERE statements.policy_resource_arn = grants.key_arn
    ) AS resource_has_policy,
    grants.statement_id AS source_statement_id,
    grants.condition AS source_condition
FROM grant_operations grants
JOIN __SCHEMA__.principal_condition_context principals
  ON principals.principal_arn = grants.grantee
JOIN grant_actions actions
  ON actions.operation = grants.operation;

-- This query combines the non-identity sources evaluated by Rust: non-S3
-- resource-policy Allows and KMS grants. S3 policy and ACL candidates remain in
-- their original bounded tables for phase 105 and are not copied into the
-- native request pipeline.
CREATE
OR REPLACE TEMP TABLE native_independent_permission_requests AS
SELECT DISTINCT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    require_policy_allow,
    principal_selector_shape,
    source_evaluation_type,
    source_statement_id,
    source_condition
FROM (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        TRUE AS require_policy_allow,
        principal_selector_shape,
        NULL::VARCHAR AS source_evaluation_type,
        NULL::VARCHAR AS source_statement_id,
        NULL::JSON AS source_condition
    FROM direct_resource_policy_requests

    UNION ALL

    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        FALSE,
        NULL::VARCHAR,
        'kms_grant'::VARCHAR,
        source_statement_id,
        source_condition
    FROM kms_grant_requests
) requests;

-- Only the common independent-request contract is consumed by phase 61; remove its
-- service/source-specific staging tables after normalization.
DROP TABLE kms_grant_requests;
DROP TABLE direct_resource_policy_requests;
