-- Normalize the identity-policy selectors reused by later preprocessing
-- phases. These scratch tables are dropped after their final consumers.
-- Remove unused ceiling-pattern copies left by older preprocessing versions.

DROP TABLE IF EXISTS boundary_action_patterns;
DROP TABLE IF EXISTS boundary_not_action_patterns;
DROP TABLE IF EXISTS boundary_resource_patterns;
DROP TABLE IF EXISTS boundary_not_resource_patterns;
DROP TABLE IF EXISTS organization_action_patterns;
DROP TABLE IF EXISTS organization_not_action_patterns;
DROP TABLE IF EXISTS organization_resource_patterns;
DROP TABLE IF EXISTS organization_not_resource_patterns;

CREATE OR REPLACE TEMP TABLE action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
WHERE has_action
  AND NOT has_not_action;

CREATE OR REPLACE TEMP TABLE not_action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
WHERE has_not_action
  AND NOT has_action;

CREATE OR REPLACE TEMP TABLE resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Resource')
WHERE has_resource
  AND NOT has_not_resource;

CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS not_resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotResource')
WHERE has_not_resource
  AND NOT has_resource;
