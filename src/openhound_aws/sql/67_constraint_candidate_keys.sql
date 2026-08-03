-- Identity-policy and direct-grant paths can describe the same principal,
-- action, and resource. This phase collapses them into one authorization key
-- and records which path types exist. Boundaries, SCPs, and RCPs can then be
-- evaluated once per key while still preserving the different boundary rules
-- for identity paths, require-Allow direct paths, and deny-only direct paths.

-- This query builds the distinct authorization keys requiring generic ceilings.
-- It uses identity-effective candidates and resource-validated direct grants.
-- Each output row represents one principal/action/evaluation-resource key with path flags.
-- When evaluating access, existing identity keys and matching direct keys collapse to
-- one row, so boundary, SCP, and RCP selectors and conditions run only once.
CREATE
OR REPLACE TABLE constraint_candidate_keys AS
WITH direct_candidate_keys AS (
    SELECT
        requests.principal_arn,
        requests.principal_account_id,
        requests.action,
        requests.evaluation_arn AS resource_arn,
        requests.resource_account_id,
        min(requests.resource_type) AS resource_type,
        bool_or(requests.boundary_mode = 'require_allow')
            AS has_direct_require_allow_path,
        bool_or(requests.boundary_mode = 'deny_only')
            AS has_direct_deny_only_path
    FROM direct_identity_effective_requests requests
    GROUP BY
        requests.principal_arn,
        requests.principal_account_id,
        requests.action,
        requests.evaluation_arn,
        requests.resource_account_id
), identity_keys AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        TRUE AS has_identity_path,
        coalesce(direct.has_direct_require_allow_path, FALSE)
            AS has_direct_require_allow_path,
        coalesce(direct.has_direct_deny_only_path, FALSE)
            AS has_direct_deny_only_path
    FROM identity_effective_candidates candidates
    LEFT JOIN direct_candidate_keys direct
      ON direct.principal_arn = candidates.principal_arn
     AND direct.principal_account_id
         IS NOT DISTINCT FROM candidates.principal_account_id
     AND direct.action = candidates.action
     AND direct.resource_arn = candidates.resource_arn
     AND direct.resource_account_id
         IS NOT DISTINCT FROM candidates.resource_account_id
), direct_only_keys AS (
    SELECT
        direct.principal_arn,
        direct.principal_account_id,
        direct.action,
        direct.resource_arn,
        direct.resource_account_id,
        direct.resource_type,
        FALSE AS has_identity_path,
        direct.has_direct_require_allow_path,
        direct.has_direct_deny_only_path
    FROM direct_candidate_keys direct
    ANTI JOIN identity_effective_candidates candidates
      ON candidates.principal_arn = direct.principal_arn
     AND candidates.principal_account_id
         IS NOT DISTINCT FROM direct.principal_account_id
     AND candidates.action = direct.action
     AND candidates.resource_arn = direct.resource_arn
     AND candidates.resource_account_id
         IS NOT DISTINCT FROM direct.resource_account_id
)
SELECT
    identity_keys.principal_arn,
    identity_keys.principal_account_id,
    identity_keys.action,
    identity_keys.resource_arn,
    identity_keys.resource_account_id,
    identity_keys.resource_type,
    identity_keys.has_identity_path,
    identity_keys.has_direct_require_allow_path,
    identity_keys.has_direct_deny_only_path
FROM identity_keys
UNION ALL
SELECT
    direct_only_keys.principal_arn,
    direct_only_keys.principal_account_id,
    direct_only_keys.action,
    direct_only_keys.resource_arn,
    direct_only_keys.resource_account_id,
    direct_only_keys.resource_type,
    direct_only_keys.has_identity_path,
    direct_only_keys.has_direct_require_allow_path,
    direct_only_keys.has_direct_deny_only_path
FROM direct_only_keys;
