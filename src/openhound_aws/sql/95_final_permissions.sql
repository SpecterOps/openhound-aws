-- Persist the generic authorization result and its unresolved Allow evidence.

-- Purpose: Materialize permissions surviving identity, boundary, SCP, and RCP evaluation.
-- Inputs: Identity candidates, shared ceiling decisions, and resource-policy statements.
-- Output grain: One principal/action/resource permission.
-- Authorization: Resource-policy presence is flagged but evaluated by the target model during conversion.
-- Consumers: principal_permission_edges and service-specific candidate expansion.
CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_triples AS
SELECT permissions.*,
       EXISTS (
           SELECT 1
           FROM __SCHEMA__.resource_policy_statements statements
           WHERE statements.policy_resource_arn = permissions.resource_arn
              OR starts_with(
                  permissions.resource_arn,
                  statements.policy_resource_arn || '/'
              )
       ) AS resource_has_policy
FROM identity_effective_candidates permissions
JOIN rcp_effective_candidates effective
  ON effective.principal_arn = permissions.principal_arn
 AND effective.action = permissions.action
 AND effective.resource_arn = permissions.resource_arn
JOIN boundary_constraint_decisions boundaries
  ON boundaries.principal_arn = permissions.principal_arn
 AND boundaries.action = permissions.action
 AND boundaries.resource_arn = permissions.resource_arn
WHERE NOT boundaries.has_boundary
   OR (
       boundaries.has_allow
       AND NOT boundaries.has_deny
   );

-- Purpose: Retain unresolved Allow conditions still required by surviving permissions.
-- Inputs: All policy-layer resolutions and final_permission_triples.
-- Output grain: One unresolved statement proof per permission/evaluation scope.
-- Authorization: Evidence is omitted when a known-true Allow already satisfies the same scope.
-- Consumers: Condition metadata in principal_permission_edges.
CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_condition_evidence AS
WITH resolutions AS (
    SELECT * FROM identity_statement_resolutions
    UNION ALL
    SELECT * FROM boundary_statement_resolutions
    UNION ALL
    SELECT * FROM scp_statement_resolutions
    UNION ALL
    SELECT * FROM rcp_statement_resolutions
), evidence AS (
    SELECT unresolved.principal_arn,
           unresolved.action,
           unresolved.resource_arn,
           unresolved.evaluation_type,
           unresolved.evaluation_scope,
           unresolved.statement_id,
           unresolved.policy_identifier,
           unresolved.condition,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM resolutions unresolved
    WHERE unresolved.effect = 'Allow'
      AND unresolved.condition_result IS NULL
      AND NOT EXISTS (
          SELECT 1
          FROM resolutions resolved
          WHERE resolved.principal_arn = unresolved.principal_arn
            AND resolved.action = unresolved.action
            AND resolved.resource_arn = unresolved.resource_arn
            AND resolved.evaluation_type = unresolved.evaluation_type
            AND resolved.evaluation_scope IS NOT DISTINCT FROM unresolved.evaluation_scope
            AND resolved.effect = 'Allow'
            AND resolved.condition_result IS TRUE
      )
)
SELECT DISTINCT evidence.*
FROM evidence
SEMI JOIN __SCHEMA__.final_permission_triples permissions
  ON permissions.principal_arn = evidence.principal_arn
 AND permissions.action = evidence.action
 AND permissions.resource_arn = evidence.resource_arn;
