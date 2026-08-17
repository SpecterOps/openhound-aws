-- This phase puts every authorization path that does not require an identity
-- Allow into one common request format. Sources include resource-policy Allows,
-- S3 ACL grants, and KMS grants. Each request records its principal, action,
-- evaluation resource, graph target, source type, and boundary behavior so the
-- shared Deny and policy-ceiling phases can evaluate all direct paths uniformly.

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
      FROM __SCHEMA__.action_evaluation_routes routes
      WHERE routes.action = actions.action
        AND routes.evaluation_owner = 'resource_model'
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
    candidates.has_condition_variables,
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

DROP VIEW direct_resource_policy_candidate_statements;
DROP VIEW direct_resource_policy_targets;

-- This query expands exact IAM user and role principals named by direct policies.
-- It uses matched Allow statements, normalized principals, and principal context.
-- Each output row represents one source Allow/request-grain resource-policy authorization source.
-- When evaluating access, role trust always requires boundary Allow; other exact roles do
-- the same, while exact users use deny-only boundary behavior.
-- These rows are used later by direct_grant_requests.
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
        'resource_policy_exact'::VARCHAR AS authorization_source,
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
        matches.has_condition_variables,
        matches.has_action,
        matches.has_not_action,
        matches.has_resource,
        matches.has_not_resource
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
), broad_requests AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        matches.action,
        matches.resource_arn,
        matches.resource_account_id,
        matches.resource_type,
        'resource_policy_wildcard'::VARCHAR AS authorization_source,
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
        matches.has_condition_variables,
        matches.has_action,
        matches.has_not_action,
        matches.has_resource,
        matches.has_not_resource
    FROM direct_resource_policy_action_target_matches matches
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.account_id = matches.resource_account_id
    WHERE matches.resource_type = 'lambda:function'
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
    authorization_source,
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
    has_condition_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource
FROM exact_requests
UNION ALL
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    authorization_source,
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
    has_condition_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource
FROM broad_requests;

-- This query resolves Resource/NotResource after direct principal expansion.
-- It uses principal-specific direct candidates and normalized policy selectors.
-- Each output row represents one source Allow/request-grain resource-policy authorization source.
-- These rows are used later by direct_grant_requests.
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
        candidates.authorization_source,
        candidates.boundary_mode,
        candidates.evaluation_arn,
        candidates.policy_resource_arn,
        candidates.resource_has_policy,
        candidates.source_statement_id,
        candidates.has_resource_variables,
        candidates.has_condition_variables,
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
    authorization_source,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    resource_selector_result AS source_selector_result,
    has_resource_variables OR has_condition_variables
        AS requires_python_evaluation
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

DROP TABLE direct_resource_policy_action_target_matches;
DROP TABLE direct_resource_policy_principal_candidates;

-- This query expands collected KMS grants into independent authorization requests.
-- It uses KMS key grants and the collected principal inventory.
-- Each output row represents one request per principal/key/modeled grant operation.
-- When evaluating access, grant constraints remain unresolved source evidence; policy
-- and generic ceilings are evaluated in the next phase.
-- These rows are used later by direct_grant_requests.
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
        grants.value AS grant
    FROM __SCHEMA__.kms_keys keys,
    json_each(coalesce(keys.grants, '[]'::JSON)) grants
)
SELECT DISTINCT
    principals.principal_arn,
    principals.account_id AS principal_account_id,
    actions.action,
    grants.key_arn AS resource_arn,
    grants.account_id AS resource_account_id,
    'kms:key'::VARCHAR AS resource_type,
    'kms_grant'::VARCHAR AS authorization_source,
    'deny_only'::VARCHAR AS boundary_mode,
    grants.key_arn AS evaluation_arn,
    grants.key_arn AS policy_resource_arn,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_statements statements
        WHERE statements.policy_resource_arn = grants.key_arn
    ) AS resource_has_policy,
    json_extract_string(grants.grant, '$.GrantId') AS source_statement_id,
    CASE
        WHEN coalesce(
            json_type(grants.grant, '$.Constraints'),
            'NULL'
        ) != 'NULL'
            THEN json_extract(grants.grant, '$.Constraints')
    END AS source_condition
FROM key_grants grants
JOIN __SCHEMA__.principal_condition_context principals
  ON principals.principal_arn
      = json_extract_string(grants.grant, '$.GranteePrincipal')
CROSS JOIN json_each(
    coalesce(json_extract(grants.grant, '$.Operations'), '[]'::JSON)
) operations
JOIN grant_actions actions
  ON actions.operation = json_extract_string(operations.value, '$');

-- This query combines all direct authorization sources at request grain.
-- It uses resource-policy requests, S3 policy/ACL requests, and KMS grants.
-- Each output row represents one stable internal ID per unique authorization request.
-- When evaluating access, no generic ceiling decision occurs in this relation.
-- These rows are used later by direct resource-policy, identity-Deny, boundary, SCP, and RCP evaluation.
CREATE
OR REPLACE TEMP TABLE direct_grant_requests AS
WITH requests AS (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        TRUE AS require_policy_allow,
        NULL::VARCHAR AS source_evaluation_type,
        NULL::VARCHAR AS source_statement_id,
        NULL::JSON AS source_condition,
        requires_python_evaluation
    FROM direct_resource_policy_requests

    UNION ALL

    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        TRUE,
        NULL::VARCHAR,
        NULL::VARCHAR,
        NULL::JSON,
        requires_python_evaluation
    FROM s3_direct_policy_candidates

    UNION ALL

    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        FALSE,
        NULL::VARCHAR,
        NULL::VARCHAR,
        NULL::JSON,
        FALSE
    FROM s3_acl_candidates

    UNION ALL

    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        FALSE,
        'kms_grant'::VARCHAR,
        source_statement_id,
        source_condition,
        FALSE
    FROM kms_grant_requests
), unique_requests AS (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        require_policy_allow,
        source_evaluation_type,
        source_statement_id,
        source_condition,
        bool_or(requires_python_evaluation) AS requires_python_evaluation
    FROM requests
    GROUP BY
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        require_policy_allow,
        source_evaluation_type,
        source_statement_id,
        source_condition
)
SELECT
    row_number() OVER () AS request_id,
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    authorization_source,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    require_policy_allow,
    source_evaluation_type,
    source_statement_id,
    source_condition,
    requires_python_evaluation
FROM unique_requests;

DROP TABLE kms_grant_requests;

-- This query retains the resource-policy Allows that produced each deduplicated request.
-- It uses Statement-grain direct candidates and direct_grant_requests.
-- Each output row represents one direct request/source Allow statement.
-- When evaluating access, these statements already passed action, resource, and principal
-- matching in phases 55/56; phase 65 only needs to resolve their conditions.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_request_sources AS
WITH sources AS (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        source_statement_id,
        source_selector_result
    FROM direct_resource_policy_requests

    UNION ALL

    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        authorization_source,
        boundary_mode,
        evaluation_arn,
        policy_resource_arn,
        resource_has_policy,
        source_statement_id,
        source_selector_result
    FROM s3_direct_policy_candidates
)
SELECT DISTINCT
    requests.request_id,
    sources.source_statement_id,
    sources.source_selector_result
FROM direct_grant_requests requests
JOIN sources
  ON sources.principal_arn = requests.principal_arn
 AND sources.principal_account_id
     IS NOT DISTINCT FROM requests.principal_account_id
 AND sources.action = requests.action
 AND sources.resource_arn = requests.resource_arn
 AND sources.resource_account_id
     IS NOT DISTINCT FROM requests.resource_account_id
 AND sources.resource_type = requests.resource_type
 AND sources.authorization_source = requests.authorization_source
 AND sources.boundary_mode = requests.boundary_mode
 AND sources.evaluation_arn = requests.evaluation_arn
 AND sources.policy_resource_arn = requests.policy_resource_arn
 AND sources.resource_has_policy = requests.resource_has_policy
WHERE requests.require_policy_allow;

DROP TABLE direct_resource_policy_requests;
DROP TABLE s3_direct_policy_candidates;
