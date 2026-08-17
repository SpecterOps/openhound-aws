-- Identity-policy and direct-grant paths can describe the same principal,
-- action, and resource. This phase collapses them into one authorization key
-- and records which path types exist. Boundaries, SCPs, and RCPs can then be
-- evaluated once per key while still preserving the different boundary rules
-- for identity paths, require-Allow direct paths, and deny-only direct paths.

-- Identity candidates already carry their compact permission IDs from phase
-- 60. Only the much smaller direct-grant side needs translation here. Keeping
-- the identity strings in place avoids a full dimension reconstruction while
-- the authorization-key joins and anti-joins use compact integers.
CREATE
OR REPLACE TEMP TABLE constraint_candidate_keys AS
WITH direct_candidate_key_ids AS (
    SELECT
        principals.principal_id,
        actions.action_id,
        targets.target_id,
        min(requests.resource_type) AS resource_type,
        bool_or(requests.boundary_mode = 'require_allow')
            AS has_direct_require_allow_path,
        bool_or(requests.boundary_mode = 'deny_only')
            AS has_direct_deny_only_path
    FROM direct_identity_effective_requests requests
    JOIN permission_principal_dimensions principals
      ON principals.principal_arn = requests.principal_arn
     AND principals.principal_account_id
         IS NOT DISTINCT FROM requests.principal_account_id
    JOIN permission_action_dimensions actions
      ON actions.action = requests.action
    JOIN permission_target_dimensions targets
      ON targets.arn = requests.evaluation_arn
     AND targets.owning_account_id
         IS NOT DISTINCT FROM requests.resource_account_id
     AND targets.resource_type = requests.resource_type
    GROUP BY
        principals.principal_id,
        actions.action_id,
        targets.target_id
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
            AS has_direct_deny_only_path,
        candidates.principal_id,
        candidates.action_id,
        candidates.target_id
    FROM identity_effective_candidates candidates
    LEFT JOIN direct_candidate_key_ids direct
      ON direct.principal_id = candidates.principal_id
     AND direct.action_id = candidates.action_id
     AND direct.target_id = candidates.target_id
), direct_only_keys AS (
    SELECT
        principals.principal_arn,
        principals.principal_account_id,
        actions.action,
        targets.arn AS resource_arn,
        targets.owning_account_id AS resource_account_id,
        direct.resource_type,
        FALSE AS has_identity_path,
        direct.has_direct_require_allow_path,
        direct.has_direct_deny_only_path,
        direct.principal_id,
        direct.action_id,
        direct.target_id
    FROM direct_candidate_key_ids direct
    ANTI JOIN identity_effective_candidates candidates
      ON candidates.principal_id = direct.principal_id
     AND candidates.action_id = direct.action_id
     AND candidates.target_id = direct.target_id
    JOIN permission_principal_dimensions principals
      ON principals.principal_id = direct.principal_id
    JOIN permission_action_dimensions actions
      ON actions.action_id = direct.action_id
    JOIN permission_target_dimensions targets
      ON targets.target_id = direct.target_id
)
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    has_identity_path,
    has_direct_require_allow_path,
    has_direct_deny_only_path,
    principal_id,
    action_id,
    target_id
FROM identity_keys

UNION ALL

SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    has_identity_path,
    has_direct_require_allow_path,
    has_direct_deny_only_path,
    principal_id,
    action_id,
    target_id
FROM direct_only_keys;

DROP TABLE identity_effective_candidates;
