-- External role trust is an account-level declaration. Aggregate every role
-- trust policy in the source account and fan wildcard selectors out only over
-- accounts present in the collected universe.
CREATE
OR REPLACE TABLE __SCHEMA__.external_role_trust_accounts AS
WITH trust_principals AS (
    SELECT statements.resource_account_id AS source_account_id,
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
SELECT DISTINCT trusts.source_account_id,
                accounts.account_id AS trusted_account_id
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
  );

-- IRSA is a structural EKS-to-role relationship. Match the cluster issuer
-- against Federated principals in AssumeRoleWithWebIdentity trust statements.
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

CREATE
OR REPLACE TABLE __SCHEMA__.eks_irsa_role_edges AS
WITH cluster_issuers AS (
    SELECT arn AS cluster_arn,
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
                coalesce(trusts.condition::VARCHAR, '') AS conditions
FROM cluster_issuers clusters
JOIN federated_trusts trusts
  ON ends_with(
      trusts.federated_principal,
      ':oidc-provider/' || clusters.issuer_path
  );

-- Resolve SSM parameter KeyId values once. DescribeParameters may return a key
-- ARN, key ID, alias name, or alias ARN for a customer-managed key.
CREATE
OR REPLACE TABLE __SCHEMA__.ssm_parameter_encryption AS
WITH parameter_metadata AS (
    SELECT coalesce(
               parameter ->> '$.ARN',
               'arn:aws:ssm:' || region || ':' || account_id || ':parameter'
                   || CASE
                          WHEN starts_with(parameter ->> '$.Name', '/')
                              THEN parameter ->> '$.Name'
                          ELSE '/' || (parameter ->> '$.Name')
                      END
           ) AS parameter_arn,
           account_id,
           region,
           parameter ->> '$.Type' AS parameter_type,
           parameter ->> '$.KeyId' AS key_id
    FROM __SCHEMA__.ssm_parameters
), key_identifiers AS (
    SELECT keys.account_id,
           keys.region,
           keys.arn AS key_arn,
           keys.key_metadata ->> '$.KeyId' AS native_key_id,
           keys.key_metadata ->> '$.KeyManager' AS key_manager,
           json_extract_string(alias.value, '$.AliasName') AS alias_name,
           json_extract_string(alias.value, '$.AliasArn') AS alias_arn
    FROM __SCHEMA__.kms_keys keys
    LEFT JOIN json_each(coalesce(keys.aliases, '[]'::JSON)) alias ON TRUE
)
SELECT DISTINCT parameters.parameter_arn,
                parameters.parameter_type,
                parameters.key_id,
                keys.key_arn,
                keys.key_manager
FROM parameter_metadata parameters
LEFT JOIN key_identifiers keys
  ON keys.account_id = parameters.account_id
 AND keys.region = parameters.region
 AND parameters.key_id IN (
        keys.key_arn,
        keys.native_key_id,
        keys.alias_name,
        keys.alias_arn
     );
