-- IAM-derived candidates require key-policy authorization. Membership in
-- boundary_effective_candidates distinguishes them from independent sources
-- that entered the shared SCP/RCP pipeline later.
CREATE
OR REPLACE TEMP TABLE kms_iam_effective_permissions AS
SELECT candidates.principal_arn,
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
JOIN resource_policy_decisions decisions
  ON decisions.principal_arn = candidates.principal_arn
 AND decisions.action = candidates.action
 AND decisions.resource_arn = candidates.resource_arn
WHERE candidates.resource_type = 'kms:key'
  AND coalesce(decisions.has_allow, FALSE)
  AND NOT coalesce(decisions.has_deny, FALSE);

-- Direct key-policy sources use the shared exact-statement finalizer from the
-- resource-policy phase. The authorization-source profile excludes account-root
-- delegation statements from direct principal grants.
CREATE
OR REPLACE TEMP VIEW kms_effective_direct_sources AS
SELECT *
FROM effective_direct_policy_sources
WHERE authorization_source = 'key_policy';

-- Grants are themselves an Allow mechanism. They need no key-policy Allow but
-- remain subject to shared organization guardrails and explicit Denies.
CREATE
OR REPLACE TEMP TABLE kms_effective_grant_sources AS
SELECT sources.*
FROM guardrail_effective_independent_sources sources
WHERE sources.authorization_source = 'grant';

CREATE
OR REPLACE TEMP TABLE kms_effective_permissions AS
WITH permissions AS (
    SELECT * FROM kms_iam_effective_permissions
    UNION
    SELECT principal_arn,
           principal_account_id,
           action,
           resource_arn,
           resource_account_id,
           resource_type
    FROM kms_effective_direct_sources
    UNION
    SELECT principal_arn,
           principal_account_id,
           action,
           resource_arn,
           resource_account_id,
           resource_type
    FROM kms_effective_grant_sources
)
SELECT permissions.*
FROM permissions
JOIN __SCHEMA__.kms_keys keys
  ON keys.arn = permissions.resource_arn
WHERE permissions.action NOT IN (
          'kms:DisableKey',
          'kms:PutKeyPolicy',
          'kms:ScheduleKeyDeletion'
      )
   OR (keys.key_metadata ->> '$.KeyManager') = 'CUSTOMER';
