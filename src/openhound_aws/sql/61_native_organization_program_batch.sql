INSERT INTO __SCHEMA__.native_organization_programs
WITH programs AS (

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
    FROM native_organization_program_keys scopes
    LEFT JOIN __SCHEMA__.organization_policy_statements statements
      ON statements.policy_eval_type = scopes.policy_eval_type
     AND statements.target_account_id = scopes.target_account_id
    WHERE scopes.program_id >= ? AND scopes.program_id < ?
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
