CREATE
OR REPLACE TEMP VIEW resource_policy_candidate_statements AS
SELECT candidates.*,
       candidates.action AS candidate_action,
       candidates.resource_arn AS candidate_resource_arn,
       statements.policy_eval_type AS constraint_type,
       statements.statement_id AS constraint_statement_id,
       statements.policy_resource_arn AS constraint_policy_identifier,
       statements.policy_resource_arn AS constraint_level_id,
       statements.effect AS constraint_effect,
       statements.condition AS constraint_condition,
       statements.has_action,
       statements.has_not_action,
       statements.has_resource
           OR statements.policy_eval_type = 'role_trust' AS has_resource,
       statements.has_not_resource
FROM rcp_effective_candidates candidates
JOIN __SCHEMA__.resource_policy_statements statements
  ON statements.policy_resource_arn = candidates.resource_arn
  OR (
      statements.resource_type = 's3:bucket'
      AND starts_with(candidates.resource_arn, statements.policy_resource_arn || '/')
  )
WHERE resource_policy_principal_matches(
    statements.principal_json,
    statements.not_principal_json,
    candidates.principal_arn,
    candidates.principal_account_id
);

CREATE
OR REPLACE TEMP TABLE resource_policy_statement_matches AS
SELECT *
FROM match_policy_statements(
    'resource_policy_candidate_statements',
    '__SCHEMA__.resource_policy_action_patterns',
    '__SCHEMA__.resource_policy_not_action_patterns',
    '__SCHEMA__.resource_policy_resource_patterns',
    '__SCHEMA__.resource_policy_not_resource_patterns'
);

CREATE
OR REPLACE TEMP VIEW resource_policy_condition_matches AS
SELECT principal_arn,
       principal_account_id,
       action,
       resource_arn,
       resource_account_id,
       resource_type,
       constraint_type AS evaluation_type,
       constraint_level_id AS evaluation_scope,
       constraint_statement_id AS statement_id,
       constraint_policy_identifier AS policy_identifier,
       constraint_effect AS effect,
       constraint_condition AS condition
FROM resource_policy_statement_matches;

CREATE
OR REPLACE TEMP TABLE resource_policy_statement_resolutions AS
SELECT *
FROM evaluate_policy_statement_conditions('resource_policy_condition_matches');

CREATE
OR REPLACE TEMP TABLE resource_policy_decisions AS
SELECT principal_arn,
       action,
       resource_arn,
       bool_or(
           effect = 'Allow'
           AND condition_result IS NOT FALSE
       ) AS has_allow,
       bool_or(
           effect = 'Deny'
           AND condition_result IS TRUE
       ) AS has_deny
FROM resource_policy_statement_resolutions
GROUP BY principal_arn, action, resource_arn;

-- Only identity-policy candidates use the generic IAM authorization rules.
-- Independent resource-policy sources are finalized separately so the exact
-- statement that created a candidate must resolve as an applicable Allow.
CREATE
OR REPLACE TEMP TABLE standard_iam_effective_permissions AS
SELECT DISTINCT candidates.principal_arn,
       candidates.principal_account_id,
       candidates.action,
       candidates.resource_arn,
       candidates.resource_account_id,
       candidates.resource_type
FROM rcp_effective_candidates candidates
JOIN boundary_effective_candidates identity_candidates
  ON identity_candidates.principal_arn = candidates.principal_arn
 AND identity_candidates.action = candidates.action
 AND identity_candidates.resource_arn = candidates.resource_arn
LEFT JOIN resource_policy_decisions decisions
  ON decisions.principal_arn = candidates.principal_arn
 AND decisions.action = candidates.action
 AND decisions.resource_arn = candidates.resource_arn
LEFT JOIN s3_bucket_authorization_context s3_context
  ON s3_context.bucket_arn = CASE candidates.resource_type
      WHEN 's3:object' THEN split_part(candidates.resource_arn, '/', 1)
      WHEN 's3:bucket' THEN candidates.resource_arn
  END
WHERE candidates.resource_type != 'kms:key'
  AND NOT (
      candidates.resource_type IN ('s3:bucket', 's3:object')
      AND candidates.principal_account_id != candidates.resource_account_id
      AND coalesce(s3_context.restrict_public_buckets, FALSE)
      AND coalesce(s3_context.has_public_policy, FALSE)
  )
  AND (
      (
          -- The attacker authors the trust policy of a not-yet-created role.
          -- The synthetic wildcard therefore needs only identity-side authorization.
          candidates.action = 'sts:AssumeRole'
          AND (
              coalesce(decisions.has_allow, FALSE)
              OR ends_with(candidates.resource_arn, ':role/*')
          )
          AND NOT coalesce(decisions.has_deny, FALSE)
      )
      OR (
          candidates.action != 'sts:AssumeRole'
          AND (
              (
                  candidates.principal_account_id = candidates.resource_account_id
                  AND NOT coalesce(decisions.has_deny, FALSE)
              )
              OR (
                  candidates.principal_account_id != candidates.resource_account_id
                  AND coalesce(decisions.has_allow, FALSE)
                  AND NOT coalesce(decisions.has_deny, FALSE)
              )
          )
      )
  );

-- Independent authorization sources have already passed their configured
-- permissions-boundary behavior. Apply the remaining shared guardrails once
-- before source-specific finalization.
CREATE
OR REPLACE TEMP TABLE guardrail_effective_independent_sources AS
SELECT sources.*
FROM boundary_effective_independent_sources sources
JOIN rcp_effective_candidates candidates
  ON candidates.principal_arn = sources.principal_arn
 AND candidates.principal_account_id = sources.principal_account_id
 AND candidates.action = sources.action
 AND candidates.resource_arn = sources.resource_arn
 AND candidates.resource_account_id = sources.resource_account_id
 AND candidates.resource_type = sources.resource_type
LEFT JOIN resource_policy_decisions decisions
  ON decisions.principal_arn = sources.principal_arn
 AND decisions.action = sources.action
 AND decisions.resource_arn = sources.resource_arn
WHERE NOT coalesce(decisions.has_deny, FALSE)
  AND NOT EXISTS (
      SELECT 1
      FROM identity_statement_resolutions denies
      WHERE denies.principal_arn = sources.principal_arn
        AND denies.action = sources.action
        AND denies.resource_arn = sources.resource_arn
        AND denies.effect = 'Deny'
        AND denies.condition_result IS TRUE
  );

CREATE
OR REPLACE TEMP TABLE effective_direct_policy_sources AS
SELECT sources.*
FROM guardrail_effective_independent_sources sources
JOIN resource_policy_statement_resolutions allows
  ON allows.principal_arn = sources.principal_arn
 AND allows.action = sources.action
 AND allows.resource_arn = sources.resource_arn
 AND allows.statement_id = sources.source_id
WHERE sources.authorization_source IN ('resource_policy', 'key_policy')
  AND allows.effect = 'Allow'
  AND allows.condition_result IS NOT FALSE;

CREATE
OR REPLACE TEMP TABLE effective_s3_acl_sources AS
SELECT sources.*
FROM guardrail_effective_independent_sources sources
JOIN s3_bucket_authorization_context context
  ON context.bucket_arn = CASE sources.resource_type
      WHEN 's3:object' THEN split_part(sources.resource_arn, '/', 1)
      ELSE sources.resource_arn
  END
WHERE sources.authorization_source = 's3_acl'
  AND NOT (
      sources.principal_account_id != sources.resource_account_id
      AND context.restrict_public_buckets
      AND context.has_public_policy
  );

CREATE
OR REPLACE TEMP TABLE standard_effective_permissions AS
SELECT * FROM standard_iam_effective_permissions
UNION
SELECT principal_arn,
       principal_account_id,
       action,
       resource_arn,
       resource_account_id,
       resource_type
FROM effective_direct_policy_sources
WHERE authorization_source = 'resource_policy'
UNION
SELECT principal_arn,
       principal_account_id,
       action,
       resource_arn,
       resource_account_id,
       resource_type
FROM effective_s3_acl_sources;
