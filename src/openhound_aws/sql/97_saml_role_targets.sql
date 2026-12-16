-- Phase 97: decide which IAM role trusts support a normalized SAML route.
--
-- This file holds the only fail-closed verdict for SAML role targets. The
-- collected `saml_service_providers` rows are candidates; conversion writes a
-- SAML node or edge only for a candidate that appears in `saml_role_targets`.
-- It reads the role trust statements of phase 30, the normalized provider rows
-- of `saml_providers`, and the organization context of phase 40.
--
-- Spec basis. AWS IAM User Guide, "Configure SAML assertions for the
-- authentication response"
-- (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html):
-- the sign-in endpoint is https://signin.aws.amazon.com/saml or
-- https://<region-code>.signin.aws.amazon.com/saml. AWS IAM User Guide,
-- "Enabling SAML 2.0 federated users to access the AWS Management Console"
-- (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-saml.html):
-- the console role trust tests the `saml:aud` key, and a SAML provider in a role
-- trust must be in the same account as the role. Initial scope: unencrypted
-- commercial AWS console routes.

-- This macro reads a scalar string or an array of strings, as a trust policy
-- allows for Action, Federated and `saml:aud`. Any other shape gives no value,
-- so one non-string member rejects the whole list.
CREATE
OR REPLACE MACRO saml_string_values(value) AS
    CASE json_type(value)
        WHEN 'VARCHAR' THEN [value ->> '$']
        WHEN 'ARRAY' THEN
            CASE
                WHEN coalesce(
                    list_bool_and(
                        list_transform(from_json(value, '["JSON"]'), x -> json_type(x) = 'VARCHAR')
                    ),
                    TRUE
                ) THEN from_json(value, '["VARCHAR"]')
                ELSE []::VARCHAR[]
            END
        ELSE []::VARCHAR[]
    END;

-- This query lists every role/provider/ACS tuple that a trust policy grants
-- exactly and completely. Each output row represents one tuple. A statement
-- counts only when all of these hold:
--   * the role has no Deny statement and no statement that is not an object;
--     a Deny could override any Allow, so it suppresses the whole role;
--   * the effect is Allow and the statement has no element other than Sid,
--     Effect, Principal, Action and Condition (NotPrincipal and NotAction may
--     only be null, as collection writes them);
--   * the action list names sts:AssumeRoleWithSAML exactly, without wildcards;
--   * the principal is only Federated;
--   * the only condition is one StringEquals test of `saml:aud` against exact
--     AWS console sign-in URLs;
--   * the federated provider is in the role's own account and its metadata
--     normalization is complete.
-- Unsupported Allow statements do not stop other supported Allow statements.
-- The management account is the shared ACS owner when the organization is known.
-- These rows are used later by SAML conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.saml_role_targets AS
WITH role_statements AS (
    SELECT policy_resource_arn AS role_arn,
           statement_json,
           effect,
           has_action,
           has_not_action,
           principal_json,
           condition
    FROM __SCHEMA__.resource_policy_statements
    WHERE policy_eval_type = 'role_trust'
), blocked_roles AS (
    SELECT DISTINCT role_arn
    FROM role_statements
    WHERE effect = 'Deny'
       OR json_type(statement_json) != 'OBJECT'
), supported_grants AS (
    SELECT statements.role_arn,
           regexp_extract(statements.role_arn, 'arn:aws:iam::([0-9]{12}):role/.+', 1) AS account_id,
           saml_string_values(json_extract(statements.principal_json, '$.Federated')) AS provider_arns,
           saml_string_values(
               json_extract(json_extract(statements.condition, '$.StringEquals.*'), '$[0]')
           ) AS acs_urls
    FROM role_statements statements
    WHERE statements.effect = 'Allow'
      AND NOT statements.has_not_action
      AND coalesce(json_type(statements.statement_json, '$.NotPrincipal'), 'NULL') = 'NULL'
      AND len(
              list_filter(
                  json_keys(statements.statement_json),
                  key -> key NOT IN ('Sid', 'Effect', 'Principal', 'Action', 'Condition',
                                     'NotPrincipal', 'NotAction')
              )
          ) = 0
      AND list_contains(
              list_transform(
                  saml_string_values(json_extract(statements.statement_json, '$.Action')),
                  action -> lower(action)
              ),
              'sts:assumerolewithsaml'
          )
      AND json_type(statements.principal_json) = 'OBJECT'
      AND json_keys(statements.principal_json) = ['Federated']
      AND json_type(statements.condition) = 'OBJECT'
      AND json_keys(statements.condition) = ['StringEquals']
      AND json_type(statements.condition, '$.StringEquals') = 'OBJECT'
      AND len(json_keys(statements.condition, '$.StringEquals')) = 1
      AND lower(json_keys(statements.condition, '$.StringEquals')[1]) = 'saml:aud'
      AND NOT EXISTS (
          SELECT 1
          FROM blocked_roles blocked
          WHERE blocked.role_arn = statements.role_arn
      )
), exact_targets AS (
    SELECT DISTINCT grants.role_arn,
                    grants.account_id,
                    providers.provider_arn,
                    routes.acs_url
    FROM supported_grants grants,
    LATERAL (SELECT unnest(grants.provider_arns) AS provider_arn) providers,
    LATERAL (SELECT unnest(grants.acs_urls) AS acs_url) routes
    WHERE len(grants.acs_urls) > 0
      AND list_bool_and(
              list_transform(
                  grants.acs_urls,
                  acs -> regexp_full_match(
                      acs,
                      'https://([a-z]{2}(-[a-z]+)+-[0-9]\.)?signin\.aws\.amazon\.com/saml'
                  )
              )
          )
)
SELECT targets.account_id,
       targets.role_arn,
       targets.provider_arn,
       targets.acs_url,
       providers.issuer_entity_id,
       organizations.management_account_id
FROM exact_targets targets
JOIN __SCHEMA__.saml_providers providers
  ON providers.arn = targets.provider_arn
 AND providers.normalization_status = 'complete'
 AND providers.issuer_entity_id IS NOT NULL
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = targets.account_id
WHERE starts_with(
          targets.provider_arn,
          'arn:aws:iam::' || targets.account_id || ':saml-provider/'
      );
