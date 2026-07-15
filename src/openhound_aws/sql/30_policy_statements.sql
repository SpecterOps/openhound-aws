CREATE
OR REPLACE TABLE __SCHEMA__.policy_statements AS
SELECT concat_ws(':', policy_source, principal_arn, policy_identifier, statement_index) AS statement_id,
       policy_source,
       policy_eval_type,
       principal_arn,
       policy_identifier,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM unnest_policy_statements('__SCHEMA__.principal_policies');

CREATE
OR REPLACE TABLE __SCHEMA__.permission_boundary_statements AS
SELECT concat_ws(':', policy_source, principal_arn, policy_identifier, statement_index) AS statement_id,
       policy_source,
       policy_eval_type,
       principal_arn,
       policy_identifier,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM unnest_policy_statements('__SCHEMA__.permission_boundary_policies');

CREATE
OR REPLACE TABLE __SCHEMA__.organization_policy_statements AS
SELECT concat_ws(':', organization_id, policy_eval_type, policy_id,
                 attachment_target_id, target_account_id, statement_index) AS statement_id,
       organization_id,
       policy_eval_type,
       target_account_id,
       attachment_target_id,
       policy_id,
       statement_json,
       effect,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM unnest_policy_statements('__SCHEMA__.effective_organization_policy_accounts');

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
SELECT concat_ws(':', resource_arn, statement_index) AS statement_id,
       policy_eval_type,
       resource_arn AS policy_resource_arn,
       resource_type,
       resource_account_id,
       statement_json,
       effect,
       principal_json,
       CASE
           WHEN coalesce(json_type(statement_json, '$.NotPrincipal'), 'NULL') != 'NULL'
               THEN json_extract(statement_json, '$.NotPrincipal')
       END AS not_principal_json,
       condition,
       has_action,
       has_not_action,
       has_resource,
       has_not_resource
FROM unnest_policy_statements('resource_policy_inputs');

CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_action_patterns AS
SELECT statement_id, pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Action');

CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_action_patterns AS
SELECT statement_id, pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'NotAction');

CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_resource_patterns AS
SELECT statement_id, pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'Resource')
UNION ALL
SELECT statement_id, policy_resource_arn
FROM __SCHEMA__.resource_policy_statements
WHERE policy_eval_type = 'role_trust'
  AND NOT has_resource
  AND NOT has_not_resource;

CREATE
OR REPLACE TABLE __SCHEMA__.resource_policy_not_resource_patterns AS
SELECT statement_id, pattern AS not_resource_pattern
FROM policy_statement_patterns('__SCHEMA__.resource_policy_statements', 'NotResource');
