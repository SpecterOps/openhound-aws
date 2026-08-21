-- Phase 50: normalize identity-policy selectors reused by later preprocessing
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

-- Cache positive Action selectors from normalized statements. The matching macros
-- reuse this compact relation while building identity and direct-grant candidates.
CREATE OR REPLACE TEMP TABLE action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
WHERE has_action
  AND NOT has_not_action;

-- Cache negative NotAction selectors separately because IAM exclusion matching has
-- different semantics from a positive Action list.
CREATE OR REPLACE TEMP TABLE not_action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
WHERE has_not_action
  AND NOT has_action;

-- Cache positive Resource selectors, retaining policy version because IAM variable
-- substitution and matching behavior can depend on the policy language version.
CREATE OR REPLACE TEMP TABLE resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Resource')
WHERE has_resource
  AND NOT has_not_resource;

-- Cache negative NotResource selectors for the corresponding exclusion path.
CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS not_resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotResource')
WHERE has_not_resource
  AND NOT has_resource;
