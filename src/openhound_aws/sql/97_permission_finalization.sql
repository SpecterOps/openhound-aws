-- Final permissions are materialized only after generic and service-specific
-- authorization phases have completed.
CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_triples AS
SELECT * FROM standard_effective_permissions
UNION
SELECT * FROM kms_effective_permissions;

CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_condition_evidence AS
WITH resolutions AS (
    SELECT * FROM identity_statement_resolutions
    UNION ALL
    SELECT * FROM boundary_statement_resolutions
    UNION ALL
    SELECT * EXCLUDE (boundary_mode)
    FROM independent_boundary_statement_resolutions
    WHERE boundary_mode = 'require_allow'
    UNION ALL
    SELECT * FROM scp_statement_resolutions
    UNION ALL
    SELECT * FROM rcp_statement_resolutions
    UNION ALL
    SELECT * FROM resource_policy_statement_resolutions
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
), grant_evidence AS (
    SELECT grants.principal_arn,
           grants.action,
           grants.resource_arn,
           'kms_grant'::VARCHAR AS evaluation_type,
           grants.resource_arn AS evaluation_scope,
           grants.source_id AS statement_id,
           grants.source_id AS policy_identifier,
           grants.source_condition AS condition,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM kms_effective_grant_sources grants
    WHERE grants.source_condition IS NOT NULL
)
SELECT DISTINCT evidence.*
FROM evidence SEMI JOIN __SCHEMA__.final_permission_triples permissions
  ON permissions.principal_arn = evidence.principal_arn
 AND permissions.action = evidence.action
 AND permissions.resource_arn = evidence.resource_arn
UNION
SELECT * FROM grant_evidence;
