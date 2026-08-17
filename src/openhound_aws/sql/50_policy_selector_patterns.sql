-- Persist the normalized selector patterns needed by conversion-time identity
-- evaluation and by the retained SQL direct-grant pipeline. This phase does
-- not expand principals, actions, and resources into permission candidates.

CREATE OR REPLACE TABLE action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
WHERE has_action
  AND NOT has_not_action;

CREATE OR REPLACE TABLE not_action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
WHERE has_not_action
  AND NOT has_action;

CREATE OR REPLACE TABLE resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Resource')
WHERE has_resource
  AND NOT has_not_resource;

CREATE OR REPLACE TABLE not_resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS not_resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotResource')
WHERE has_not_resource
  AND NOT has_resource;

CREATE OR REPLACE TABLE boundary_action_patterns AS
SELECT statement_id,
       pattern AS action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'Action'
     )
WHERE has_action
  AND NOT has_not_action;

CREATE OR REPLACE TABLE boundary_not_action_patterns AS
SELECT statement_id,
       pattern AS not_action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'NotAction'
     )
WHERE has_not_action
  AND NOT has_action;

CREATE OR REPLACE TABLE boundary_resource_patterns AS
SELECT statement_id,
       pattern AS resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'Resource'
     )
WHERE has_resource
  AND NOT has_not_resource;

CREATE OR REPLACE TABLE boundary_not_resource_patterns AS
SELECT statement_id,
       pattern AS not_resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'NotResource'
     )
WHERE has_not_resource
  AND NOT has_resource;

CREATE OR REPLACE TABLE organization_action_patterns AS
SELECT statement_id,
       pattern AS action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'Action'
     )
WHERE has_action
  AND NOT has_not_action;

CREATE OR REPLACE TABLE organization_not_action_patterns AS
SELECT statement_id,
       pattern AS not_action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'NotAction'
     )
WHERE has_not_action
  AND NOT has_action;

CREATE OR REPLACE TABLE organization_resource_patterns AS
SELECT statement_id,
       pattern AS resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'Resource'
     )
WHERE has_resource
  AND NOT has_not_resource;

CREATE OR REPLACE TABLE organization_not_resource_patterns AS
SELECT statement_id,
       pattern AS not_resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'NotResource'
     )
WHERE has_not_resource
  AND NOT has_resource;
