INSERT INTO __SCHEMA__.native_organization_programs
WITH selected AS MATERIALIZED (
    SELECT program_id, policy_eval_type, target_account_id
    FROM native_organization_program_keys WHERE program_id >= ? AND program_id < ?
), scopes AS (
    -- Bound the total number of scope lists before collecting any statements.
    SELECT selected.program_id, selected.policy_eval_type, selected.target_account_id,
           list(DISTINCT policies.attachment_target_id ORDER BY policies.attachment_target_id) AS required_scopes
    FROM selected
    JOIN __SCHEMA__.effective_organization_policy_accounts policies
      USING (policy_eval_type, target_account_id)
    WHERE policies.policy_document IS NOT NULL
    GROUP BY selected.program_id, selected.policy_eval_type, selected.target_account_id
), programs AS (

    -- Preserve statement scope and ordering so the generic evaluator can apply each
    -- organization-policy layer and return stable evidence.
    SELECT
        scopes.program_id,
        scopes.policy_eval_type,
        scopes.target_account_id,
        scopes.required_scopes,
        coalesce(
            list(struct_pack(
                statement_id := statements.statement_id,
                evaluation_type := statements.policy_eval_type,
                evaluation_scope := statements.attachment_target_id,
                policy_identifier := statements.policy_id,
                policy_version := statements.policy_version,
                statement := statements.statement_json
            ) ORDER BY
                statements.attachment_target_id,
                statements.policy_id,
                statements.statement_id
            ) FILTER (WHERE statements.statement_id IS NOT NULL),
            []
        ) AS statements
    FROM scopes
    LEFT JOIN __SCHEMA__.organization_policy_statements statements
      ON statements.policy_eval_type = scopes.policy_eval_type
     AND statements.target_account_id = scopes.target_account_id
    GROUP BY
        scopes.program_id,
        scopes.policy_eval_type,
        scopes.target_account_id,
        scopes.required_scopes

)
SELECT
    program_id,
    policy_eval_type,
    target_account_id,
    to_json(struct_pack(
        scopes := required_scopes,
        statements := statements
    ))::VARCHAR AS program
FROM programs
ORDER BY program_id;
