-- Persist the generic authorization result and its unresolved Allow evidence.

-- Purpose: Materialize permissions surviving identity, boundary, SCP, and RCP evaluation.
-- Inputs: Final shared ceiling decisions and resource-policy statements.
-- Output grain: One principal/action/resource permission.
-- Authorization: Resource-policy presence is flagged but evaluated by the target model during conversion.
-- Consumers: principal_permission_edges and service-specific candidate expansion.
CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_triples AS
SELECT permissions.principal_arn,
       permissions.principal_account_id,
       permissions.action,
       permissions.resource_arn,
       permissions.resource_account_id,
       permissions.resource_type,
       EXISTS (
           SELECT 1
           FROM __SCHEMA__.resource_policy_statements statements
           WHERE statements.policy_resource_arn = permissions.resource_arn
              OR starts_with(
                  permissions.resource_arn,
                  statements.policy_resource_arn || '/'
              )
       ) AS resource_has_policy
FROM rcp_effective_candidates permissions
WHERE permissions.has_identity_path;

-- Purpose: Retain unresolved Allow conditions/selectors and target-dependent
-- identity Denies still required by surviving permissions.
-- Inputs: All policy-layer resolutions and final_permission_triples.
-- Output grain: One unresolved statement proof per permission/evaluation scope.
-- Authorization: Evidence is omitted when a known-true Allow already satisfies the same scope.
-- Consumers: Condition metadata in principal_permission_edges.
CREATE
OR REPLACE TABLE __SCHEMA__.final_permission_condition_evidence AS
WITH resolutions AS (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        effect,
        condition,
        resource_selector_result,
        condition_result
    FROM identity_statement_resolutions
    UNION ALL
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        effect,
        condition,
        resource_selector_result,
        condition_result
    FROM boundary_statement_resolutions
    UNION ALL
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        effect,
        condition,
        resource_selector_result,
        condition_result
    FROM scp_statement_resolutions
    UNION ALL
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        effect,
        condition,
        resource_selector_result,
        condition_result
    FROM rcp_statement_resolutions
), selector_statements AS (
    SELECT
        statement_id,
        policy_eval_type,
        policy_version,
        statement_json
    FROM __SCHEMA__.policy_statements
    UNION ALL
    SELECT
        statement_id,
        policy_eval_type,
        policy_version,
        statement_json
    FROM __SCHEMA__.permission_boundary_statements
    UNION ALL
    SELECT
        statement_id,
        policy_eval_type,
        policy_version,
        statement_json
    FROM __SCHEMA__.organization_policy_statements
), unresolved_allows AS (
    SELECT
        unresolved.principal_arn,
        unresolved.action,
        unresolved.resource_arn,
        unresolved.evaluation_type,
        unresolved.evaluation_scope,
        unresolved.statement_id,
        unresolved.policy_identifier,
        unresolved.condition,
        unresolved.resource_selector_result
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
            AND resolved.evaluation_scope
                IS NOT DISTINCT FROM unresolved.evaluation_scope
            AND resolved.effect = 'Allow'
            AND resolved.condition_result IS TRUE
      )
), condition_allow_evidence AS (
    SELECT
           unresolved.principal_arn,
           unresolved.action,
           unresolved.resource_arn,
           unresolved.evaluation_type,
           unresolved.evaluation_scope,
           unresolved.statement_id,
           unresolved.policy_identifier,
           unresolved.condition,
           'Allow'::VARCHAR AS effect,
           NULL::JSON AS resource,
           NULL::JSON AS not_resource,
           NULL::VARCHAR AS policy_version,
           NULL::VARCHAR AS evaluation_resource_arn,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM unresolved_allows unresolved
    WHERE unresolved.resource_selector_result IS NOT NULL
), selector_allow_evidence AS (
    SELECT
           unresolved.principal_arn,
           unresolved.action,
           unresolved.resource_arn,
           unresolved.evaluation_type,
           unresolved.evaluation_scope,
           unresolved.statement_id,
           unresolved.policy_identifier,
           unresolved.condition,
           'Allow'::VARCHAR AS effect,
           json_extract(
               selector_statements.statement_json,
               '$.Resource'
           ) AS resource,
           json_extract(
               selector_statements.statement_json,
               '$.NotResource'
           ) AS not_resource,
           selector_statements.policy_version,
           unresolved.resource_arn AS evaluation_resource_arn,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM unresolved_allows unresolved
    JOIN selector_statements
      ON selector_statements.statement_id = unresolved.statement_id
     AND selector_statements.policy_eval_type = unresolved.evaluation_type
    WHERE unresolved.resource_selector_result IS NULL
), deny_evidence AS (
    SELECT
           unresolved.principal_arn,
           unresolved.action,
           unresolved.resource_arn,
           unresolved.evaluation_type || '_deny' AS evaluation_type,
           unresolved.statement_id AS evaluation_scope,
           unresolved.statement_id,
           unresolved.policy_identifier,
           unresolved.condition,
           'Deny'::VARCHAR AS effect,
           json_extract(
               selector_statements.statement_json,
               '$.Resource'
           ) AS resource,
           json_extract(
               selector_statements.statement_json,
               '$.NotResource'
           ) AS not_resource,
           selector_statements.policy_version,
           unresolved.resource_arn AS evaluation_resource_arn,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM resolutions unresolved
    JOIN selector_statements
      ON selector_statements.statement_id = unresolved.statement_id
     AND selector_statements.policy_eval_type = unresolved.evaluation_type
    WHERE unresolved.effect = 'Deny'
      AND unresolved.resource_selector_result IS NULL
      AND unresolved.condition_result IS NULL
), evidence AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        condition,
        effect,
        resource,
        not_resource,
        policy_version,
        evaluation_resource_arn,
        resolution,
        defaulted
    FROM condition_allow_evidence
    UNION ALL
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        condition,
        effect,
        resource,
        not_resource,
        policy_version,
        evaluation_resource_arn,
        resolution,
        defaulted
    FROM selector_allow_evidence
    UNION ALL
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        condition,
        effect,
        resource,
        not_resource,
        policy_version,
        evaluation_resource_arn,
        resolution,
        defaulted
    FROM deny_evidence
)
SELECT DISTINCT
    evidence.principal_arn,
    evidence.action,
    evidence.resource_arn,
    evidence.evaluation_type,
    evidence.evaluation_scope,
    evidence.statement_id,
    evidence.policy_identifier,
    evidence.condition,
    evidence.effect,
    evidence.resource,
    evidence.not_resource,
    evidence.policy_version,
    evidence.evaluation_resource_arn,
    evidence.resolution,
    evidence.defaulted
FROM evidence
SEMI JOIN __SCHEMA__.final_permission_triples permissions
  ON permissions.principal_arn = evidence.principal_arn
 AND permissions.action = evidence.action
 AND permissions.resource_arn = evidence.resource_arn;
