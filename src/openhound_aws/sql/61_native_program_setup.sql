-- Principal programs are serialized in bounded batches by transforms.py.

-- Serialize effective SCP and RCP programs per target account. required_scopes tells
-- Rust which organization attachment scopes must each contribute an Allow.
CREATE OR REPLACE TEMP TABLE native_organization_program_keys AS
WITH scopes AS (
    -- Determine the organization attachment scopes applicable to each account before
    -- collecting their statements into one program.
    SELECT
        policy_eval_type,
        target_account_id,
        list(DISTINCT attachment_target_id ORDER BY attachment_target_id)
            AS required_scopes
    FROM __SCHEMA__.effective_organization_policy_accounts
    WHERE policy_document IS NOT NULL
      AND policy_eval_type IN ('scp', 'rcp')
    GROUP BY policy_eval_type, target_account_id
)
SELECT
    (row_number() OVER (ORDER BY policy_eval_type, target_account_id) - 1)::UINTEGER AS program_id,
    policy_eval_type, target_account_id, required_scopes
FROM scopes;

CREATE OR REPLACE TABLE __SCHEMA__.native_organization_programs (
    program_id UINTEGER, policy_eval_type VARCHAR, target_account_id VARCHAR, program VARCHAR
);

-- Assign resource-local IDs to non-policy authorization sources, currently direct
-- resource grants such as KMS grants. They are represented as synthetic Allow inputs
-- rather than service-specific logic in Rust.
CREATE OR REPLACE TEMP TABLE native_authorization_sources AS
WITH sources AS (
    SELECT DISTINCT
        targets.target_id AS resource_id,
        requests.source_evaluation_type AS evaluation_type,
        requests.policy_resource_arn AS evaluation_scope,
        requests.source_statement_id AS statement_id,
        requests.source_condition AS condition
    FROM native_independent_permission_requests requests
    JOIN permission_target_dimensions targets
      ON targets.arn = requests.evaluation_arn
     AND targets.resource_type = requests.resource_type
    WHERE requests.source_evaluation_type IS NOT NULL
)
SELECT
    resource_id,
    (row_number() OVER (
        PARTITION BY resource_id
        ORDER BY evaluation_type, statement_id, condition
    ) - 1)::UINTEGER AS source_id,
    evaluation_type,
    evaluation_scope,
    statement_id,
    condition
FROM sources;
