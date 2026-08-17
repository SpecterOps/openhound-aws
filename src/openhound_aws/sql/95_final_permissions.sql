-- This phase stores the permissions that survived identity-policy, boundary,
-- SCP, and RCP evaluation. Each row identifies a principal, modeled action,
-- and evaluation resource. A resource-policy flag tells conversion-time service
-- evaluators whether they must still apply policy rules owned by the target.
-- Unresolved conditions are stored separately as evidence so Python can finish
-- evaluation with request context that is unavailable during preprocessing.

-- This query materializes permissions surviving identity, boundary, SCP, and RCP evaluation.
-- It uses final shared ceiling decisions and resource-policy statements.
-- Each output row represents one principal/action/resource permission.
-- Resource-policy presence is flagged here, but the target model evaluates that
-- policy during conversion.
-- These rows are used later by principal_permission_edges and service-specific candidate expansion.
CREATE
OR REPLACE TEMP TABLE final_permission_triples AS
WITH permission_resources AS (
    SELECT DISTINCT resource_arn
    FROM rcp_effective_candidates
    WHERE has_identity_path
), resources_with_policies AS (
    SELECT resources.resource_arn
    FROM permission_resources resources
    WHERE EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_statements statements
        WHERE statements.policy_resource_arn = resources.resource_arn
           OR starts_with(
               resources.resource_arn,
               statements.policy_resource_arn || '/'
           )
    )
)
SELECT
       permissions.principal_arn,
       permissions.principal_account_id,
       permissions.action,
       permissions.resource_arn,
       permissions.resource_account_id,
       permissions.resource_type,
       policies.resource_arn IS NOT NULL AS resource_has_policy
FROM rcp_effective_candidates permissions
LEFT JOIN resources_with_policies policies
  ON policies.resource_arn = permissions.resource_arn
WHERE permissions.has_identity_path;

-- This query retains unresolved Allow conditions/selectors and target-dependent
-- identity Denies still required by surviving permissions.
-- It uses All policy-layer resolutions and final_permission_triples.
-- Each output row represents one unresolved statement proof per permission/evaluation scope.
-- When evaluating access, evidence is omitted when a known-true Allow already satisfies the same scope.
-- These rows are used later by condition metadata in principal_permission_edges.
CREATE
OR REPLACE TEMP TABLE final_permission_condition_evidence AS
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
), known_true_allows AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
    FROM identity_known_true_allow_keys
    UNION ALL
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
    FROM boundary_statement_resolutions
    WHERE effect = 'Allow'
      AND condition_result IS TRUE
    UNION ALL
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
    FROM scp_statement_resolutions
    WHERE effect = 'Allow'
      AND condition_result IS TRUE
    UNION ALL
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
    FROM rcp_statement_resolutions
    WHERE effect = 'Allow'
      AND condition_result IS TRUE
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
          FROM known_true_allows resolved
          WHERE resolved.principal_arn = unresolved.principal_arn
            AND resolved.action = unresolved.action
            AND resolved.resource_arn = unresolved.resource_arn
            AND resolved.evaluation_type = unresolved.evaluation_type
            AND resolved.evaluation_scope
                IS NOT DISTINCT FROM unresolved.evaluation_scope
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
SEMI JOIN final_permission_triples permissions
  ON permissions.principal_arn = evidence.principal_arn
 AND permissions.action = evidence.action
 AND permissions.resource_arn = evidence.resource_arn;

DROP TABLE identity_known_true_allow_keys;
