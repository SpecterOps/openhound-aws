-- Phase 106: build bounded S3 object requests and object inventory.
-- __OPENHOUND_TRANSFORM_SECTION__:identity_actions
-- Object collection can produce many targets beneath one bucket. This phase
-- avoids expanding every identity statement to every object during
-- preprocessing. Instead, it builds compact principal/action/bucket routes.
-- During bucket conversion, Python applies the complete identity and bucket
-- policy selectors, conditions, boundaries, SCPs, and RCPs to each collected
-- object that falls within a route.
--
-- This query retains principals, modeled object actions, and the bucket-compatible
-- portion of each possible identity-policy Allow selector.
-- It uses action-matched identity statements, resource patterns, and the
-- modeled action/resource definitions.
-- Each output row represents one principal/action/bucket-pattern route.
-- When evaluating access, the bucket pattern only bounds candidate routing. Complete
-- Resource selectors and all policy ceilings are evaluated against each
-- concrete collected object by the Python evaluator.
CREATE
OR REPLACE TEMP TABLE s3_object_identity_actions AS
SELECT DISTINCT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    actions.action,
    CASE
        WHEN statements.has_not_resource
          OR NOT statements.has_resource
          OR patterns.resource_pattern IS NULL
          OR contains(
              split_part(patterns.resource_pattern, '/', 1),
              '$' || chr(123)
          )
            THEN NULL::VARCHAR
        ELSE split_part(patterns.resource_pattern, '/', 1)
    END AS bucket_pattern
FROM __SCHEMA__.policy_statements statements
CROSS JOIN (
    SELECT DISTINCT action
    FROM __SCHEMA__.action_resource_types
    WHERE resource_type = 's3:object'
) actions
LEFT JOIN resource_patterns patterns
  ON patterns.statement_id = statements.statement_id
 AND patterns.policy_eval_type = statements.policy_eval_type
 AND patterns.effect = statements.effect
WHERE statements.effect = 'Allow'
  AND policy_action_selectors_match(
      statements.statement_id,
      actions.action,
      statements.has_action,
      statements.has_not_action,
      'action_patterns',
      'not_action_patterns'
  );

-- __OPENHOUND_TRANSFORM_SECTION__:policy_principal_routes
-- This query selects bucket-policy Allows by modeled object action without
-- matching their Resource selector to the synthetic bucket namespace.
-- It uses normalized bucket-policy statements and action selectors.
-- Each output row represents one Allow statement/bucket/object-action route.
-- This route only identifies a potentially matching principal. Concrete Resource, condition, and
-- policy-ceiling evaluation remains in Python.
CREATE
OR REPLACE TEMP TABLE s3_object_policy_action_allows AS
SELECT
    statements.statement_id,
    statements.policy_resource_arn AS bucket_arn,
    statements.resource_account_id,
    actions.action,
    statements.principal_json,
    json_extract(statements.statement_json, '$.NotPrincipal')
        AS not_principal_json
FROM __SCHEMA__.resource_policy_statements statements
JOIN __SCHEMA__.s3_bucket_authorization_context buckets
  ON buckets.bucket_arn = statements.policy_resource_arn
CROSS JOIN (
    SELECT DISTINCT
        types.action
    FROM __SCHEMA__.action_resource_types types
    WHERE types.resource_type = 's3:object'
) actions
WHERE statements.resource_type = 's3:bucket'
  AND statements.effect = 'Allow'
  AND policy_action_selectors_match(
      statements.statement_id,
      actions.action,
      statements.has_action,
      statements.has_not_action,
      '__SCHEMA__.resource_policy_action_patterns',
      '__SCHEMA__.resource_policy_not_action_patterns'
  );

CREATE
OR REPLACE TEMP TABLE s3_object_policy_principal_selectors AS
-- Normalize Principal.AWS scalar, array, and wildcard forms to one selector per row.
SELECT
    statements.statement_id,
    json_extract_string(selectors.value, '$') AS principal_selector
FROM s3_object_policy_action_allows statements,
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

CREATE
OR REPLACE TEMP TABLE s3_object_policy_not_principal_selectors AS
-- Normalize NotPrincipal.AWS using the same representation for exclusion matching.
SELECT
    statements.statement_id,
    json_extract_string(selectors.value, '$') AS principal_selector
FROM s3_object_policy_action_allows statements,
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

-- __OPENHOUND_TRANSFORM_SECTION__:bucket_request_routing
-- This query routes compact identity requests to same-account buckets and to
-- cross-account buckets whose policy Principal may delegate the action.
-- It uses principal/actions, bucket context, and bucket-policy principal routes.
-- Each output row represents one principal/action/bucket request.
-- When evaluating access, this table is a bounded candidate index, not an Allow result.
CREATE
OR REPLACE TABLE __SCHEMA__.s3_object_permission_requests AS
WITH same_account_requests AS (
    SELECT
        buckets.bucket_arn,
        actions.principal_arn,
        actions.principal_account_id,
        actions.action
    FROM s3_object_identity_actions actions
    JOIN __SCHEMA__.s3_bucket_authorization_context buckets
      ON buckets.account_id = actions.principal_account_id
     AND (
         actions.bucket_pattern IS NULL
         OR buckets.bucket_arn GLOB actions.bucket_pattern
     )
), exact_principal_requests AS (
    SELECT
        policies.bucket_arn,
        actions.principal_arn,
        actions.principal_account_id,
        actions.action
    FROM s3_object_policy_action_allows policies
    JOIN s3_object_policy_principal_selectors selectors
      ON selectors.statement_id = policies.statement_id
    JOIN s3_object_identity_actions actions
      ON actions.action = policies.action
     AND actions.principal_arn = selectors.principal_selector
     AND (
         actions.bucket_pattern IS NULL
         OR policies.bucket_arn GLOB actions.bucket_pattern
     )
    WHERE actions.principal_account_id != policies.resource_account_id
      AND (
          strpos(selectors.principal_selector, ':user/') > 0
          OR strpos(selectors.principal_selector, ':role/') > 0
      )
), account_principal_requests AS (
    SELECT
        policies.bucket_arn,
        actions.principal_arn,
        actions.principal_account_id,
        actions.action
    FROM s3_object_policy_action_allows policies
    JOIN s3_object_policy_principal_selectors selectors
      ON selectors.statement_id = policies.statement_id
    JOIN s3_object_identity_actions actions
      ON actions.action = policies.action
     AND actions.principal_account_id = CASE
         WHEN regexp_full_match(
             selectors.principal_selector,
             '[0-9]{12}'
         ) THEN selectors.principal_selector
         WHEN ends_with(selectors.principal_selector, ':root')
             THEN split_part(selectors.principal_selector, ':', 5)
     END
     AND (
         actions.bucket_pattern IS NULL
         OR policies.bucket_arn GLOB actions.bucket_pattern
     )
    WHERE actions.principal_account_id != policies.resource_account_id
      AND (
          regexp_full_match(selectors.principal_selector, '[0-9]{12}')
          OR ends_with(selectors.principal_selector, ':root')
      )
), wildcard_principal_requests AS (
    SELECT
        policies.bucket_arn,
        actions.principal_arn,
        actions.principal_account_id,
        actions.action
    FROM s3_object_policy_action_allows policies
    JOIN s3_object_identity_actions actions
      ON actions.action = policies.action
     AND (
         actions.bucket_pattern IS NULL
         OR policies.bucket_arn GLOB actions.bucket_pattern
     )
    WHERE actions.principal_account_id != policies.resource_account_id
      AND EXISTS (
          SELECT 1
          FROM s3_object_policy_principal_selectors selectors
          WHERE selectors.statement_id = policies.statement_id
            AND selectors.principal_selector = '*'
      )
), not_principal_requests AS (
    SELECT
        policies.bucket_arn,
        actions.principal_arn,
        actions.principal_account_id,
        actions.action
    FROM s3_object_policy_action_allows policies
    JOIN s3_object_identity_actions actions
      ON actions.action = policies.action
     AND (
         actions.bucket_pattern IS NULL
         OR policies.bucket_arn GLOB actions.bucket_pattern
     )
    WHERE actions.principal_account_id != policies.resource_account_id
      AND NOT EXISTS (
          SELECT 1
          FROM s3_object_policy_principal_selectors selectors
          WHERE selectors.statement_id = policies.statement_id
      )
      AND EXISTS (
          SELECT 1
          FROM s3_object_policy_not_principal_selectors selectors
          WHERE selectors.statement_id = policies.statement_id
      )
      AND NOT EXISTS (
          SELECT 1
          FROM s3_object_policy_not_principal_selectors selectors
          WHERE selectors.statement_id = policies.statement_id
            AND matches_aws_principal_selector(
                actions.principal_arn,
                actions.principal_account_id,
                selectors.principal_selector
            )
      )
)
SELECT
    bucket_arn,
    principal_arn,
    principal_account_id,
    action
FROM same_account_requests
UNION
SELECT
    bucket_arn,
    principal_arn,
    principal_account_id,
    action
FROM exact_principal_requests
UNION
SELECT
    bucket_arn,
    principal_arn,
    principal_account_id,
    action
FROM account_principal_requests
UNION
SELECT
    bucket_arn,
    principal_arn,
    principal_account_id,
    action
FROM wildcard_principal_requests
UNION
SELECT
    bucket_arn,
    principal_arn,
    principal_account_id,
    action
FROM not_principal_requests;

-- Object request routing is complete; these shared selector scratch tables have no
-- later consumers. Each legacy IF EXISTS drop is redundant after its preceding
-- unconditional drop; both forms are retained here because this change is comments-only.
DROP TABLE action_patterns;
DROP TABLE IF EXISTS action_patterns;
DROP TABLE not_action_patterns;
DROP TABLE IF EXISTS not_action_patterns;
DROP TABLE resource_patterns;
DROP TABLE IF EXISTS resource_patterns;

-- __OPENHOUND_TRANSFORM_SECTION__:object_inventory
-- This query materializes the bounded object endpoints used by bucket conversion.
-- It uses optional collected S3 object inventory.
-- Each output row represents one parent bucket/object ARN pair.
-- These rows are used later by Indexed bucket-owned exact-object conversion.
SET VARIABLE s3_object_inventory_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_objects'
        ) THEN 'SELECT bucket_arn, to_json(object) AS object_json FROM __SCHEMA__.s3_objects'
        ELSE 'SELECT NULL::VARCHAR AS bucket_arn, NULL::JSON AS object_json WHERE FALSE'
    END
);

CREATE
OR REPLACE TABLE __SCHEMA__.s3_object_inventory AS
SELECT DISTINCT
    objects.bucket_arn,
    objects.bucket_arn || '/' || json_extract_string(
        objects.object_json,
        '$.Key'
    ) AS object_arn
FROM query(getvariable('s3_object_inventory_input_query')) objects
WHERE objects.bucket_arn IS NOT NULL
  AND json_extract_string(objects.object_json, '$.Key') IS NOT NULL;

-- Add synthetic object targets discovered from policies or modeled resources even
-- when the optional object collector did not return them. Avoid duplicate ARNs.
INSERT INTO __SCHEMA__.s3_object_inventory
SELECT DISTINCT
    split_part(resources.arn, '/', 1) AS bucket_arn,
    resources.arn AS object_arn
FROM __SCHEMA__.resources_with_identities resources
WHERE resources.resource_type = 's3:object'
  AND contains(resources.arn, '/')
  AND NOT EXISTS (
      SELECT 1
      FROM __SCHEMA__.s3_object_inventory inventory
      WHERE inventory.object_arn = resources.arn
  );
