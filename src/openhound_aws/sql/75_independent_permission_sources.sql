-- Independent permission sources do not require an identity-policy Allow.
-- They enter the shared organization-policy pipeline after identity candidates
-- have already passed permissions-boundary evaluation.
CREATE
OR REPLACE TEMP VIEW known_iam_principals AS
SELECT arn AS principal_arn,
       account_id AS principal_account_id,
       'user' AS principal_type
FROM __SCHEMA__.users
UNION ALL
SELECT arn, account_id, 'role'
FROM __SCHEMA__.roles;

CREATE
OR REPLACE TEMP MACRO direct_principal_matches(
    principal_selector,
    not_principal_selector,
    candidate_principal_arn,
    candidate_account_id,
    allow_wildcard_principal
) AS (
    CASE
        WHEN principal_selector IS NOT NULL THEN coalesce(
            EXISTS (
                SELECT 1
                FROM json_each(
                    CASE
                        WHEN json_type(principal_selector) = 'VARCHAR'
                            THEN json_array(principal_selector)
                        WHEN json_type(principal_selector, '$.AWS') = 'ARRAY'
                            THEN json_extract(principal_selector, '$.AWS')
                        WHEN json_type(principal_selector, '$.AWS') IS NOT NULL
                            THEN json_array(json_extract(principal_selector, '$.AWS'))
                        ELSE '[]'::JSON
                    END
                ) principals
                WHERE json_extract_string(principals.value, '$') != candidate_account_id
                  AND json_extract_string(principals.value, '$')
                      != 'arn:aws:iam::' || candidate_account_id || ':root'
                  AND (
                      (
                          allow_wildcard_principal
                          AND json_extract_string(principals.value, '$') = '*'
                      )
                      OR (
                          json_extract_string(principals.value, '$') != '*'
                          AND candidate_principal_arn GLOB json_extract_string(principals.value, '$')
                      )
                  )
            ),
            FALSE
        )
        WHEN not_principal_selector IS NOT NULL THEN NOT aws_principal_matches(
            not_principal_selector,
            candidate_principal_arn,
            candidate_account_id
        )
        ELSE FALSE
    END
);

CREATE
OR REPLACE TEMP MACRO is_public_aws_principal(principal_selector) AS (
    CASE
        WHEN json_type(principal_selector) = 'VARCHAR'
            THEN json_extract_string(principal_selector, '$') = '*'
        WHEN json_type(principal_selector, '$.AWS') = 'VARCHAR'
            THEN json_extract_string(principal_selector, '$.AWS') = '*'
        WHEN json_type(principal_selector, '$.AWS') = 'ARRAY'
            THEN EXISTS (
                SELECT 1
                FROM json_each(json_extract(principal_selector, '$.AWS')) principals
                WHERE json_extract_string(principals.value, '$') = '*'
            )
        ELSE FALSE
    END
);

CREATE
OR REPLACE TEMP TABLE s3_bucket_authorization_context AS
WITH account_bpa_inputs AS (
    SELECT account_id,
           json_extract(
               to_json(blocks),
               '$.public_access_block_configuration'
           ) AS public_access_block_configuration
    FROM __SCHEMA__.s3_account_public_access_blocks blocks
), account_bpa AS (
    SELECT account_id,
           bool_or(coalesce(
               (public_access_block_configuration ->> '$.BlockPublicAcls')::BOOLEAN,
               FALSE
           )) AS block_public_acls,
           bool_or(coalesce(
               (public_access_block_configuration ->> '$.IgnorePublicAcls')::BOOLEAN,
               FALSE
           )) AS ignore_public_acls,
           bool_or(coalesce(
               (public_access_block_configuration ->> '$.BlockPublicPolicy')::BOOLEAN,
               FALSE
           )) AS block_public_policy,
           bool_or(coalesce(
               (public_access_block_configuration ->> '$.RestrictPublicBuckets')::BOOLEAN,
               FALSE
           )) AS restrict_public_buckets
    FROM account_bpa_inputs
    GROUP BY account_id
), bucket_inputs AS (
    SELECT buckets.arn,
           buckets.account_id,
           buckets.region,
           json_extract(
               to_json(buckets),
               '$.ownership_controls'
           ) AS ownership_controls,
           json_extract(
               to_json(buckets),
               '$.public_access_block_configuration'
           ) AS public_access_block_configuration
    FROM __SCHEMA__.s3_buckets buckets
)
SELECT buckets.arn AS bucket_arn,
       buckets.account_id AS bucket_account_id,
       buckets.region,
       buckets.ownership_controls ->> '$.Rules[0].ObjectOwnership'
           AS object_ownership,
       coalesce(
           (buckets.public_access_block_configuration ->> '$.BlockPublicAcls')::BOOLEAN,
           FALSE
       ) OR coalesce(accounts.block_public_acls, FALSE) AS block_public_acls,
       coalesce(
           (buckets.public_access_block_configuration ->> '$.IgnorePublicAcls')::BOOLEAN,
           FALSE
       ) OR coalesce(accounts.ignore_public_acls, FALSE) AS ignore_public_acls,
       coalesce(
           (buckets.public_access_block_configuration ->> '$.BlockPublicPolicy')::BOOLEAN,
           FALSE
       ) OR coalesce(accounts.block_public_policy, FALSE) AS block_public_policy,
       coalesce(
           (buckets.public_access_block_configuration ->> '$.RestrictPublicBuckets')::BOOLEAN,
           FALSE
       ) OR coalesce(accounts.restrict_public_buckets, FALSE)
           AS restrict_public_buckets,
       EXISTS (
           SELECT 1
           FROM __SCHEMA__.resource_policy_statements statements
           WHERE statements.policy_resource_arn = buckets.arn
             AND statements.effect = 'Allow'
             AND is_public_aws_principal(statements.principal_json)
       ) AS has_public_policy
FROM bucket_inputs buckets
LEFT JOIN account_bpa accounts
  ON accounts.account_id = buckets.account_id;

-- These profiles define the narrow cases where a resource-policy Allow can
-- independently authorize a known same-account IAM principal. Account-root
-- selectors remain delegation, not direct grants.
CREATE
OR REPLACE TEMP VIEW direct_policy_source_actions AS
SELECT rules.policy_eval_type,
       rules.policy_resource_type,
       rules.resource_type,
       rules.policy_resource_scope,
       actions.action,
       rules.authorization_source,
       rules.allow_wildcard_principal,
       rules.user_boundary_mode,
       rules.role_boundary_mode
FROM __SCHEMA__.authorization_source_rules rules
JOIN __SCHEMA__.action_resource_types actions
  ON actions.resource_type = rules.resource_type
 AND (
     rules.action_scope = 'resource_type'
     OR (
         rules.action_scope = 'action'
         AND actions.action = rules.action
     )
 );

CREATE
OR REPLACE TEMP VIEW direct_policy_allow_candidate_statements AS
SELECT principals.principal_arn,
       principals.principal_account_id,
       principals.principal_type,
       sources.action,
       targets.arn AS resource_arn,
       targets.owning_account_id AS resource_account_id,
       targets.resource_type,
       sources.authorization_source,
       sources.user_boundary_mode,
       sources.role_boundary_mode,
       sources.action AS candidate_action,
       targets.arn AS candidate_resource_arn,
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
FROM __SCHEMA__.resource_policy_statements statements
JOIN direct_policy_source_actions sources
  ON sources.policy_eval_type = statements.policy_eval_type
 AND sources.policy_resource_type = statements.resource_type
JOIN policy_resources targets
  ON targets.resource_type = sources.resource_type
 AND (
     targets.evaluation_action IS NULL
     OR targets.evaluation_action = sources.action
 )
 AND (
     (
         sources.policy_resource_scope = 'self'
         AND targets.arn = statements.policy_resource_arn
     )
     OR (
         sources.policy_resource_scope = 'descendant'
         AND starts_with(targets.arn, statements.policy_resource_arn || '/')
     )
 )
JOIN known_iam_principals principals
  ON principals.principal_account_id = targets.owning_account_id
 AND direct_principal_matches(
        statements.principal_json,
        statements.not_principal_json,
        principals.principal_arn,
        principals.principal_account_id,
        sources.allow_wildcard_principal
     )
WHERE statements.effect = 'Allow'
  AND (
      statements.policy_eval_type != 'role_trust'
      OR statements.principal_json IS NOT NULL
  );

CREATE
OR REPLACE TEMP TABLE direct_policy_statement_matches AS
SELECT *
FROM match_policy_statements(
    'direct_policy_allow_candidate_statements',
    '__SCHEMA__.resource_policy_action_patterns',
    '__SCHEMA__.resource_policy_not_action_patterns',
    '__SCHEMA__.resource_policy_resource_patterns',
    '__SCHEMA__.resource_policy_not_resource_patterns'
);

CREATE
OR REPLACE TEMP TABLE direct_policy_candidate_sources AS
SELECT DISTINCT principal_arn,
                principal_account_id,
                action,
                resource_arn,
                resource_account_id,
                resource_type,
                authorization_source,
                constraint_statement_id AS source_id,
                constraint_condition AS source_condition,
                CASE
                    WHEN principal_type = 'role' THEN role_boundary_mode
                    ELSE user_boundary_mode
                END AS boundary_mode
FROM direct_policy_statement_matches;

-- KMS grant operation names are normalized only for actions represented by the
-- graph edge catalog.
CREATE
OR REPLACE TEMP TABLE kms_grant_candidate_sources AS
WITH grant_actions(operation, action) AS (
    VALUES
        ('CreateGrant', 'kms:CreateGrant'),
        ('Decrypt', 'kms:Decrypt'),
        ('Encrypt', 'kms:Encrypt'),
        ('GenerateDataKey', 'kms:GenerateDataKey')
)
SELECT DISTINCT principals.principal_arn,
                principals.principal_account_id,
                actions.action,
                keys.arn AS resource_arn,
                keys.account_id AS resource_account_id,
                'kms:key' AS resource_type,
                'grant' AS authorization_source,
                coalesce(grant.value ->> '$.GrantId', 'unknown') AS source_id,
                CASE
                    WHEN coalesce(json_type(grant.value, '$.Constraints'), 'NULL') != 'NULL'
                         AND len(json_keys(grant.value, '$.Constraints')) > 0
                        THEN json_extract(grant.value, '$.Constraints')
                END AS source_condition,
                'deny_only' AS boundary_mode
FROM __SCHEMA__.kms_keys keys,
     json_each(coalesce(keys.grants, '[]'::JSON)) grant,
     json_each(coalesce(json_extract(grant.value, '$.Operations'), '[]'::JSON)) operation
JOIN grant_actions actions
  ON actions.operation = json_extract_string(operation.value, '$')
JOIN known_iam_principals principals
  ON principals.principal_arn = (grant.value ->> '$.GranteePrincipal');

-- Existing public ACL grants are independent resource authorization sources.
-- BlockPublicAcls affects ACL writes; IgnorePublicAcls controls whether an
-- already-present public grant participates in authorization.
CREATE
OR REPLACE TEMP TABLE s3_acl_candidate_sources AS
WITH acl_actions(permission, action, resource_type) AS (
    VALUES
        ('READ', 's3:ListBucket', 's3:bucket'),
        ('READ_ACP', 's3:GetBucketAcl', 's3:bucket'),
        ('WRITE', 's3:PutObject', 's3:object'),
        ('WRITE_ACP', 's3:PutBucketAcl', 's3:bucket')
)
SELECT DISTINCT principals.principal_arn,
                principals.principal_account_id,
                actions.action,
                CASE actions.resource_type
                    WHEN 's3:object' THEN buckets.arn || '/*'
                    ELSE buckets.arn
                END AS resource_arn,
                buckets.account_id AS resource_account_id,
                actions.resource_type,
                's3_acl' AS authorization_source,
                buckets.arn || '/acl/' || grants.key || '/' || actions.action
                    AS source_id,
                NULL::JSON AS source_condition,
                'deny_only' AS boundary_mode
FROM __SCHEMA__.s3_buckets buckets
JOIN s3_bucket_authorization_context context
  ON context.bucket_arn = buckets.arn
CROSS JOIN json_each(coalesce(json_extract(buckets.acl, '$.Grants'), '[]'::JSON)) grants
JOIN acl_actions actions
  ON (grants.value ->> '$.Permission') = actions.permission
  OR (grants.value ->> '$.Permission') = 'FULL_CONTROL'
CROSS JOIN known_iam_principals principals
WHERE context.object_ownership IS DISTINCT FROM 'BucketOwnerEnforced'
  AND NOT context.ignore_public_acls
  AND (grants.value ->> '$.Grantee.Type') = 'Group'
  AND (
      ends_with((grants.value ->> '$.Grantee.URI'), '/AllUsers')
      OR ends_with((grants.value ->> '$.Grantee.URI'), '/AuthenticatedUsers')
  );

CREATE
OR REPLACE TEMP TABLE independent_permission_sources AS
SELECT * FROM direct_policy_candidate_sources
UNION ALL
SELECT * FROM kms_grant_candidate_sources
UNION ALL
SELECT * FROM s3_acl_candidate_sources;

CREATE
OR REPLACE TEMP VIEW independent_boundary_candidate_statements AS
SELECT sources.*,
       sources.action AS candidate_action,
       sources.resource_arn AS candidate_resource_arn,
       'permissions_boundary' AS constraint_type,
       statements.statement_id AS constraint_statement_id,
       statements.policy_identifier AS constraint_policy_identifier,
       NULL::VARCHAR AS constraint_level_id,
       statements.effect AS constraint_effect,
       statements.condition AS constraint_condition,
       statements.has_action,
       statements.has_not_action,
       statements.has_resource,
       statements.has_not_resource
FROM independent_permission_sources sources
JOIN __SCHEMA__.permission_boundary_statements statements
  ON statements.principal_arn = sources.principal_arn;

CREATE
OR REPLACE TEMP TABLE independent_boundary_statement_matches AS
SELECT *
FROM match_policy_statements(
    'independent_boundary_candidate_statements',
    'boundary_action_patterns',
    'boundary_not_action_patterns',
    'boundary_resource_patterns',
    'boundary_not_resource_patterns'
);

CREATE
OR REPLACE TEMP VIEW independent_boundary_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id,
       action,
       resource_arn,
       resource_account_id,
       resource_type,
       boundary_mode,
       constraint_type AS evaluation_type,
       constraint_policy_identifier AS evaluation_scope,
       constraint_statement_id AS statement_id,
       constraint_policy_identifier AS policy_identifier,
       constraint_effect AS effect,
       constraint_condition AS condition
FROM independent_boundary_statement_matches;

CREATE
OR REPLACE TEMP TABLE independent_boundary_statement_resolutions AS
SELECT *
FROM evaluate_policy_statement_conditions(
    'independent_boundary_policy_statement_matches'
);

CREATE
OR REPLACE TEMP TABLE boundary_effective_independent_sources AS
WITH known_boundary_principals AS (
    SELECT DISTINCT principal_arn
    FROM __SCHEMA__.permission_boundary_policies
    WHERE policy_document IS NOT NULL
), boundary_decisions AS (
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
    FROM independent_boundary_statement_resolutions
    GROUP BY principal_arn, action, resource_arn
)
SELECT sources.*
FROM independent_permission_sources sources
LEFT JOIN known_boundary_principals boundaries
  ON boundaries.principal_arn = sources.principal_arn
LEFT JOIN boundary_decisions decisions
  ON decisions.principal_arn = sources.principal_arn
 AND decisions.action = sources.action
 AND decisions.resource_arn = sources.resource_arn
WHERE boundaries.principal_arn IS NULL
   OR CASE sources.boundary_mode
          WHEN 'require_allow' THEN
              coalesce(decisions.has_allow, FALSE)
              AND NOT coalesce(decisions.has_deny, FALSE)
          WHEN 'deny_only' THEN NOT coalesce(decisions.has_deny, FALSE)
          ELSE FALSE
      END;

CREATE
OR REPLACE TEMP TABLE independent_permission_candidates AS
SELECT DISTINCT principal_arn,
                principal_account_id,
                action,
                resource_arn,
                resource_account_id,
                resource_type
FROM boundary_effective_independent_sources;

CREATE
OR REPLACE TEMP TABLE organization_input_candidates AS
SELECT * FROM boundary_effective_candidates
UNION
SELECT * FROM independent_permission_candidates;
