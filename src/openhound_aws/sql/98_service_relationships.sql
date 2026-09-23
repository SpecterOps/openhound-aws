-- Phase 98: derive structural relationships from role trust policies. It
-- records which services a role names, which collected external accounts are
-- trusted, and which EKS clusters share an OIDC issuer with a trusted federated
-- principal. These are relationship candidates rather than complete AssumeRole
-- decisions; conditions remain available for later evaluation where required.

-- This query prepares the service principals trusted by every collected IAM role.
-- It uses role-trust statements and normalized action patterns.
-- Each output row represents one distinct account/role/service-principal tuple.
-- When evaluating access, conditions are not evaluated; this matches PassRole's structural trust check.
-- These rows are used later by account-batched PassRole composition during User and Role conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.role_trusted_services AS
SELECT DISTINCT
    statements.resource_account_id AS account_id,
    statements.policy_resource_arn AS role_arn,
    json_extract_string(service.value, '$') AS trusted_service
FROM __SCHEMA__.resource_policy_statements statements
CROSS JOIN json_each(
    CASE
        WHEN json_type(statements.principal_json) = 'VARCHAR'
            THEN json_array(statements.principal_json)
        WHEN json_type(statements.principal_json, '$.Service') = 'ARRAY'
            THEN json_extract(statements.principal_json, '$.Service')
        WHEN json_type(statements.principal_json, '$.Service') = 'VARCHAR'
            THEN json_array(
                json_extract(statements.principal_json, '$.Service')
            )
        ELSE '[]'::JSON
    END
) service
WHERE statements.policy_eval_type = 'role_trust'
  AND lower(statements.effect) = 'allow'
  AND json_extract_string(service.value, '$') IS NOT NULL
  AND (
      (
          statements.has_action
          AND EXISTS (
              SELECT 1
              FROM __SCHEMA__.resource_policy_action_patterns patterns
              WHERE patterns.statement_id = statements.statement_id
                AND lower('sts:AssumeRole') GLOB lower(patterns.action_pattern)
          )
      )
      OR (
          NOT statements.has_action
          AND statements.has_not_action
          AND NOT EXISTS (
              SELECT 1
              FROM __SCHEMA__.resource_policy_not_action_patterns patterns
              WHERE patterns.statement_id = statements.statement_id
                AND lower('sts:AssumeRole')
                    GLOB lower(patterns.not_action_pattern)
          )
      )
  );

-- This query identifies collected external accounts trusted by roles in each source account.
-- It uses role-trust statements, normalized action patterns, and collected accounts.
-- Each output row represents one distinct source account/trusted account pair.
-- When evaluating access, conditions are not evaluated; this is a structural trust declaration.
-- These rows are used later by account external-trust edge conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.external_role_trust_accounts AS
WITH trust_principals AS (
    SELECT statements.resource_account_id AS source_account_id,
           statements.statement_id,
           statements.condition,
           json_extract_string(principal.value, '$') AS principal_selector
    FROM __SCHEMA__.resource_policy_statements statements
    CROSS JOIN json_each(
        CASE
            WHEN json_type(statements.principal_json) = 'VARCHAR'
                THEN json_array(statements.principal_json)
            WHEN json_type(statements.principal_json, '$.AWS') = 'ARRAY'
                THEN json_extract(statements.principal_json, '$.AWS')
            WHEN json_type(statements.principal_json, '$.AWS') = 'VARCHAR'
                THEN json_array(json_extract(statements.principal_json, '$.AWS'))
            ELSE '[]'::JSON
        END
    ) principal
    WHERE statements.policy_eval_type = 'role_trust'
      AND statements.effect = 'Allow'
      AND (
          (
              statements.has_action
              AND EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_action_patterns patterns
                  WHERE patterns.statement_id = statements.statement_id
                    AND (
                        patterns.action_pattern = '*'
                        OR lower('sts:AssumeRole') GLOB lower(patterns.action_pattern)
                    )
              )
          )
          OR (
              statements.has_not_action
              AND NOT EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_not_action_patterns patterns
                  WHERE patterns.statement_id = statements.statement_id
                    AND (
                        patterns.not_action_pattern = '*'
                        OR lower('sts:AssumeRole') GLOB lower(patterns.not_action_pattern)
                    )
              )
          )
      )
)
SELECT trusts.source_account_id,
       accounts.account_id AS trusted_account_id,
       string_agg(
           DISTINCT trusts.statement_id,
           ', '
           ORDER BY trusts.statement_id
       ) AS allow_sources,
       coalesce(
           to_json(
               list(
                   DISTINCT trusts.condition
                   ORDER BY trusts.condition
               ) FILTER (WHERE trusts.condition IS NOT NULL)
           )::VARCHAR,
           ''
       ) AS trust_policy_conditions
FROM trust_principals trusts
CROSS JOIN __SCHEMA__.accounts accounts
WHERE trusts.source_account_id != accounts.account_id
  AND (
      trusts.principal_selector = '*'
      OR (
          regexp_full_match(trusts.principal_selector, '[0-9]{12}')
          AND trusts.principal_selector = accounts.account_id
      )
      OR (
          starts_with(trusts.principal_selector, 'arn:')
          AND split_part(trusts.principal_selector, ':', 5) != ''
          AND accounts.account_id GLOB split_part(
              trusts.principal_selector,
              ':',
              5
          )
      )
  )
GROUP BY trusts.source_account_id, accounts.account_id;

-- This query selects the collected EKS input or an empty typed fallback query.
-- It uses information_schema table inventory.
-- Each output row represents one DuckDB query string variable.
-- These rows are used later by eks_irsa_role_edges.
SET VARIABLE eks_cluster_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 'eks_clusters'
        ) THEN 'SELECT arn, identity FROM __SCHEMA__.eks_clusters'
        ELSE 'SELECT NULL::VARCHAR AS arn, NULL::JSON AS identity WHERE FALSE'
    END
);

-- This query matches EKS OIDC issuers to Federated role-trust principals.
-- It uses optional EKS clusters and AssumeRoleWithWebIdentity trust statements.
-- Each output row represents one distinct cluster/role relationship with raw condition JSON.
-- When evaluating access, this is structural issuer matching; trust conditions remain unevaluated.
-- These rows are used later by EKS IRSA edge conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.eks_irsa_role_edges AS
WITH cluster_issuers AS (
    SELECT arn AS cluster_arn,
           rtrim(identity ->> '$.oidc.issuer', '/') AS oidc_issuer,
           rtrim(
               replace(identity ->> '$.oidc.issuer', 'https://', ''),
               '/'
           ) AS issuer_path
    FROM query(getvariable('eks_cluster_input_query'))
    WHERE identity ->> '$.oidc.issuer' IS NOT NULL
), federated_trusts AS (
    SELECT statements.statement_id,
           statements.policy_resource_arn AS role_arn,
           statements.condition,
           json_extract_string(federated.value, '$') AS federated_principal
    FROM __SCHEMA__.resource_policy_statements statements
    CROSS JOIN json_each(
        CASE
            WHEN json_type(statements.principal_json, '$.Federated') = 'ARRAY'
                THEN json_extract(statements.principal_json, '$.Federated')
            WHEN json_type(statements.principal_json, '$.Federated') = 'VARCHAR'
                THEN json_array(json_extract(statements.principal_json, '$.Federated'))
            ELSE '[]'::JSON
        END
    ) federated
    WHERE statements.policy_eval_type = 'role_trust'
      AND statements.effect = 'Allow'
      AND (
          (
              statements.has_action
              AND EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_action_patterns patterns
                  WHERE patterns.statement_id = statements.statement_id
                    AND (
                        patterns.action_pattern = '*'
                        OR lower('sts:AssumeRoleWithWebIdentity')
                           GLOB lower(patterns.action_pattern)
                    )
              )
          )
          OR (
              statements.has_not_action
              AND NOT EXISTS (
                  SELECT 1
                  FROM __SCHEMA__.resource_policy_not_action_patterns patterns
                  WHERE patterns.statement_id = statements.statement_id
                    AND (
                        patterns.not_action_pattern = '*'
                        OR lower('sts:AssumeRoleWithWebIdentity')
                           GLOB lower(patterns.not_action_pattern)
                    )
              )
          )
      )
)
SELECT DISTINCT clusters.cluster_arn,
                trusts.role_arn,
                clusters.oidc_issuer,
                coalesce(trusts.condition::VARCHAR, '') AS conditions
FROM cluster_issuers clusters
JOIN federated_trusts trusts
  ON ends_with(
      trusts.federated_principal,
      ':oidc-provider/' || clusters.issuer_path
  );
