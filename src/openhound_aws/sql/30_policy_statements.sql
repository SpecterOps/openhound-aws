-- Normalize policy documents into statement and selector relations.

-- This query expands every identity-policy document that applies to an IAM
-- user or role. Each output row contains one principal, the policy source and
-- identifier, the statement position, the original statement JSON, its
-- Allow/Deny effect, selectors, and condition. Later phases can therefore
-- evaluate principal permissions one statement at a time without repeatedly
-- parsing the original policy documents. Phase 40 evaluates conditions and
-- phase 50 expands the action and resource selectors.
CREATE
OR REPLACE TABLE __SCHEMA__.policy_statements AS
SELECT concat_ws(':', policies.policy_source, policies.principal_arn,
                 policies.policy_identifier, statements.statement_index) AS statement_id,
       policies.policy_source,
       policies.policy_eval_type,
       policies.principal_arn,
       policies.policy_identifier,
       statements.policy_version,
       policy_version = '2012-10-17'
           AND (
               contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.Resource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
               OR contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.NotResource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
           ) AS has_resource_variables,
       policy_version = '2012-10-17'
           AND contains(
               coalesce(CAST(condition AS VARCHAR), ''),
               '$' || chr(123)
           ) AS has_condition_variables,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM __SCHEMA__.principal_policies policies,
LATERAL unnest_policy_statements(policies.policy_document) statements;

-- This query expands the permissions boundary attached to each principal.
-- Each output row contains one boundary statement together with its principal,
-- policy identifier, statement position, effect, selectors, and condition.
-- Phase 40 evaluates its conditions and phase 70 checks whether the boundary
-- still permits each candidate permission.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_boundary_statements AS
SELECT concat_ws(':', policies.policy_source, policies.principal_arn,
                 policies.policy_identifier, statements.statement_index) AS statement_id,
       policies.policy_source,
       policies.policy_eval_type,
       policies.principal_arn,
       policies.policy_identifier,
       statements.policy_version,
       policy_version = '2012-10-17'
           AND (
               contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.Resource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
               OR contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.NotResource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
           ) AS has_resource_variables,
       policy_version = '2012-10-17'
           AND contains(
               coalesce(CAST(condition AS VARCHAR), ''),
               '$' || chr(123)
           ) AS has_condition_variables,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM __SCHEMA__.permission_boundary_policies policies,
LATERAL unnest_policy_statements(policies.policy_document) statements;

-- This query expands every SCP and RCP that applies to an account, including
-- policies inherited from an organization root or organizational unit. Each
-- output row contains one statement, the attachment scope that introduced it,
-- the affected account, its selectors, effect, and condition. Phases 80 and 90
-- use these rows to apply SCP and RCP limits independently for each scope.
CREATE
OR REPLACE TABLE __SCHEMA__.organization_policy_statements AS
SELECT concat_ws(':', policies.organization_id, policies.policy_eval_type,
                 policies.policy_id, policies.attachment_target_id,
                 policies.target_account_id, statements.statement_index) AS statement_id,
       policies.organization_id,
       policies.policy_eval_type,
       policies.target_account_id,
       policies.attachment_target_id,
       policies.policy_id,
       statements.policy_version,
       policy_version = '2012-10-17'
           AND (
               contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.Resource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
               OR contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.NotResource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
           ) AS has_resource_variables,
       policy_version = '2012-10-17'
           AND contains(
               coalesce(CAST(condition AS VARCHAR), ''),
               '$' || chr(123)
           ) AS has_condition_variables,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM __SCHEMA__.effective_organization_policy_accounts policies,
LATERAL unnest_policy_statements(policies.policy_document) statements;

-- This query expands policies owned by resources, plus IAM role trust policies.
-- Each output row contains one statement and identifies the resource that owns
-- the policy. This table does not grant access: service-specific evaluators must
-- still match the Principal, action, resource, condition, and any service rules.
-- Later phases use it for role trust, IRSA, external-account trust, S3 access,
-- KMS policies, Lambda policies, and other resource-owned authorization.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_statements AS
WITH resource_policy_inputs AS (
    SELECT 'resource' AS policy_eval_type,
           policies.resource_arn,
           policies.resource_type,
           resources.owning_account_id AS resource_account_id,
           policies.policy AS policy_document
    FROM __SCHEMA__.resource_policies policies
    LEFT JOIN __SCHEMA__.resources_with_identities resources
        ON resources.arn = policies.resource_arn
    UNION ALL
    SELECT 'role_trust',
           roles.arn,
           'iam:role',
           roles.account_id,
           roles.assume_role_policy_document
    FROM __SCHEMA__.roles roles
)
SELECT concat_ws(':', policies.resource_arn, statements.statement_index) AS statement_id,
       policies.policy_eval_type,
       policies.resource_arn AS policy_resource_arn,
       policies.resource_type,
       policies.resource_account_id,
       statements.policy_version,
       policy_version = '2012-10-17'
           AND (
               contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.Resource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
               OR contains(
                   coalesce(
                       CAST(json_extract(statement_json, '$.NotResource') AS VARCHAR),
                       ''
                   ),
                   '$' || chr(123)
               )
           ) AS has_resource_variables,
       policy_version = '2012-10-17'
           AND contains(
               coalesce(CAST(condition AS VARCHAR), ''),
               '$' || chr(123)
           ) AS has_condition_variables,
       statement_json,
       effect,
       principal_json,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM resource_policy_inputs policies,
LATERAL unnest_policy_statements(policies.policy_document) statements;

-- This query normalizes the four resource-policy selector dimensions.
-- It uses resource_policy_statements and policy_statement_patterns.
-- Each output row represents one statement/selector value in each corresponding table.
-- These rows are used later by service relationship transforms, S3 expansion,
-- and Python resource-policy evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_action_patterns AS
SELECT statement_id, pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Action');

-- This query normalizes resource-policy NotAction selectors.
-- Each output row represents one statement/NotAction pattern.
-- These rows are used later by resource-policy action complement matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_action_patterns AS
SELECT statement_id, pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'NotAction');

-- This query normalizes resource-policy Resource selectors.
-- Each output row represents one statement/Resource pattern.
-- These rows are used later by resource-policy target matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_resource_patterns AS
SELECT statement_id, pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Resource')
UNION ALL
SELECT statement_id, '*' AS resource_pattern
FROM __SCHEMA__.resource_policy_statements
WHERE NOT has_resource
  AND NOT has_not_resource;

-- This query normalizes resource-policy NotResource selectors.
-- Each output row represents one statement/NotResource pattern.
-- These rows are used later by resource-policy target complement matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_resource_patterns AS
SELECT statement_id, pattern AS not_resource_pattern
FROM policy_statement_patterns(
    '__SCHEMA__.resource_policy_statements',
    'NotResource'
);

-- This query normalizes AWS Principal selectors from resource and trust policies.
-- It uses resource_policy_statements principal_json.
-- Each output row represents one statement/AWS principal selector.
-- These rows are used later by direct-grant request generation and complete policy evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_principal_patterns AS
SELECT
    statements.statement_id,
    json_extract_string(selectors.value, '$') AS principal_pattern
FROM __SCHEMA__.resource_policy_statements statements,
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

-- This query normalizes AWS NotPrincipal selectors from resource and trust policies.
-- Each output row represents one statement/AWS excluded-principal selector.
-- These rows are used later by direct-grant request generation and complete policy evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_principal_patterns AS
SELECT
    statements.statement_id,
    json_extract_string(selectors.value, '$') AS not_principal_pattern
FROM __SCHEMA__.resource_policy_statements statements,
json_each(
    CASE
        WHEN json_type(
            json_extract(statements.statement_json, '$.NotPrincipal')
        ) = 'VARCHAR'
            THEN json_array(
                json_extract(statements.statement_json, '$.NotPrincipal')
            )
        WHEN json_type(statements.statement_json, '$.NotPrincipal.AWS') = 'ARRAY'
            THEN json_extract(statements.statement_json, '$.NotPrincipal.AWS')
        WHEN coalesce(
            json_type(statements.statement_json, '$.NotPrincipal.AWS'),
            'NULL'
        ) != 'NULL'
            THEN json_array(
                json_extract(statements.statement_json, '$.NotPrincipal.AWS')
            )
        ELSE '[]'::JSON
    END
) selectors;
