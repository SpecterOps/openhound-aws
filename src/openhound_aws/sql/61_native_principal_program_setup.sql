-- Phase 61: build conversion-ready native evaluator programs and scalar requests.
-- DuckDB resolves policy
-- attachments, selectors, concrete targets, and organization-policy scope;
-- it does not make an authorization decision in this phase.

-- Collect every principal referenced by either identity-derived routes or independent
-- authorization sources. UNION deduplicates principals shared by both input paths.
CREATE OR REPLACE TEMP TABLE native_evaluation_principals AS
SELECT
    principal_id,
    principal_arn,
    principal_account_id
FROM __SCHEMA__.identity_route_principals

UNION

SELECT
    dimensions.principal_id,
    dimensions.principal_arn,
    dimensions.principal_account_id
FROM permission_principal_dimensions dimensions
SEMI JOIN native_independent_permission_requests requests
  ON requests.principal_arn = dimensions.principal_arn
 AND requests.principal_account_id
     IS NOT DISTINCT FROM dimensions.principal_account_id;

-- Number principals before batching so account-local IDs stay global and stable.
CREATE OR REPLACE TEMP TABLE native_numbered_principals AS
SELECT
    principal_id,
    (row_number() OVER (
        PARTITION BY principal_account_id ORDER BY principal_id
    ) - 1)::UINTEGER AS account_principal_id,
    principal_arn,
    principal_account_id
FROM native_evaluation_principals;

CREATE OR REPLACE TABLE __SCHEMA__.native_principal_programs (
    principal_id UINTEGER,
    account_principal_id UINTEGER,
    principal_arn VARCHAR,
    principal_account_id VARCHAR,
    program VARCHAR
);
