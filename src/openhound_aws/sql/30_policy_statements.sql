-- Normalize policy documents into statement and selector relations.

-- Purpose: Expand effective identity policies into normalized statements.
-- Inputs: principal_policies and unnest_policy_statements.
-- Output grain: One statement per effective principal/policy document/index.
-- Consumers: Identity selector expansion, condition evaluation, and concrete reevaluation.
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

-- Purpose: Expand permissions-boundary policies into normalized statements.
-- Inputs: permission_boundary_policies and unnest_policy_statements.
-- Output grain: One statement per principal/boundary policy/index.
-- Consumers: Boundary selector matching, condition evaluation, and concrete reevaluation.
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

-- Purpose: Expand effective SCP/RCP documents into normalized statements.
-- Inputs: effective_organization_policy_accounts and unnest_policy_statements.
-- Output grain: One statement per policy/attachment scope/affected account/index.
-- Consumers: SCP/RCP evaluation and concrete organization-constraint reevaluation.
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

-- Purpose: Normalize collected resource policies and IAM role trust policies.
-- Inputs: resource_policies, resources_with_identities, and roles.
-- Output grain: One statement per policy-owning resource/index.
-- Authorization: Statements are retained for service-specific evaluation; access is not decided here.
-- Consumers: Service evaluators, role trust, IRSA, external trust, and S3 expansion.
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

-- Purpose: Normalize the four resource-policy selector dimensions.
-- Inputs: resource_policy_statements and policy_statement_patterns.
-- Output grain: One row per statement/selector value in each corresponding table.
-- Consumers: Service relationship transforms, S3 expansion, and Python resource-policy evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_action_patterns AS
SELECT statement_id, pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Action');

-- Purpose: Normalize resource-policy NotAction selectors.
-- Output grain: One statement/NotAction pattern.
-- Consumers: Resource-policy action complement matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_action_patterns AS
SELECT statement_id, pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'NotAction');

-- Purpose: Normalize resource-policy Resource selectors.
-- Output grain: One statement/Resource pattern.
-- Consumers: Resource-policy target matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_resource_patterns AS
SELECT statement_id, pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Resource')
UNION ALL
SELECT statement_id, '*' AS resource_pattern
FROM __SCHEMA__.resource_policy_statements
WHERE NOT has_resource
  AND NOT has_not_resource;

-- Purpose: Normalize resource-policy NotResource selectors.
-- Output grain: One statement/NotResource pattern.
-- Consumers: Resource-policy target complement matching.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_resource_patterns AS
SELECT statement_id, pattern AS not_resource_pattern
FROM policy_statement_patterns(
    '__SCHEMA__.resource_policy_statements',
    'NotResource'
);

-- Purpose: Normalize AWS Principal selectors from resource and trust policies.
-- Inputs: resource_policy_statements principal_json.
-- Output grain: One statement/AWS principal selector.
-- Consumers: Direct-grant request generation and complete policy evaluation.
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

-- Purpose: Normalize AWS NotPrincipal selectors from resource and trust policies.
-- Output grain: One statement/AWS excluded-principal selector.
-- Consumers: Direct-grant request generation and complete policy evaluation.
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
