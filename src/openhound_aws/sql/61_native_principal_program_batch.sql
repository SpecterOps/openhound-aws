-- Serialize one generic Rust principal program per referenced principal. Each program
-- contains principal condition context, identity statements, and boundary statements;
-- account-local IDs let conversion address the compact program arrays directly.
INSERT INTO __SCHEMA__.native_principal_programs
WITH statements AS (
    -- Present identity policies and permissions boundaries through one statement
    -- shape, while retaining evaluation type so Rust applies the correct ceiling.
    SELECT
        principal_arn,
        statement_id,
        policy_eval_type,
        policy_identifier AS evaluation_scope,
        policy_identifier,
        policy_version,
        statement_json
    FROM __SCHEMA__.policy_statements

    UNION ALL

    SELECT
        principal_arn,
        statement_id,
        policy_eval_type,
        policy_identifier AS evaluation_scope,
        policy_identifier,
        policy_version,
        statement_json
    FROM __SCHEMA__.permission_boundary_statements
), programs AS (
    -- Aggregate all policy inputs and normalized principal context into the JSON
    -- contract accepted by NativeEvaluator. This is serialization, not evaluation.
    SELECT
        principals.principal_id,
        principals.account_principal_id,
        principals.principal_arn,
        principals.principal_account_id,
        to_json(struct_pack(
            principal_arn := principals.principal_arn,
            has_boundary := boundaries.principal_arn IS NOT NULL,
            context := struct_pack(
                "values" := json_object(
                    'aws:principalaccount',
                    CASE WHEN context.account_id IS NOT NULL
                         THEN json_array(context.account_id) ELSE NULL END,
                    'aws:principalarn', json_array(principals.principal_arn),
                    'aws:principalorgid',
                    CASE WHEN context.org_id IS NOT NULL
                         THEN json_array(context.org_id) ELSE NULL END,
                    'aws:principalorgpaths',
                    CASE WHEN context.org_path IS NOT NULL
                         THEN json_array(context.org_path) ELSE NULL END,
                    'aws:principaltype',
                    CASE WHEN context.principal_type IS NOT NULL
                         THEN json_array(context.principal_type) ELSE NULL END,
                    'aws:userid',
                    CASE WHEN context.userid IS NOT NULL
                         THEN json_array(context.userid) ELSE NULL END,
                    'aws:username',
                    CASE WHEN context.username IS NOT NULL
                         THEN json_array(context.username) ELSE NULL END
                ),
                principal_tags := coalesce((
                    SELECT json_group_object(
                        lower(tags.value->>'$.Key'),
                        json_array(tags.value->>'$.Value')
                    )
                    FROM json_each(coalesce(context.tags, json('[]'))) tags
                ), json('{}')),
                principal_tags_known := coalesce(
                    context.principal_tags_known,
                    false
                ),
                resource_tags := json('{}'),
                resource_tags_known := false
            ),
            identity := coalesce(
                list(struct_pack(
                    statement_id := statements.statement_id,
                    evaluation_type := statements.policy_eval_type,
                    evaluation_scope := statements.evaluation_scope,
                    policy_identifier := statements.policy_identifier,
                    policy_version := statements.policy_version,
                    statement := statements.statement_json
                ) ORDER BY statements.statement_id)
                    FILTER (WHERE statements.policy_eval_type = 'identity'),
                []
            ),
            boundary := coalesce(
                list(struct_pack(
                    statement_id := statements.statement_id,
                    evaluation_type := statements.policy_eval_type,
                    evaluation_scope := statements.evaluation_scope,
                    policy_identifier := statements.policy_identifier,
                    policy_version := statements.policy_version,
                    statement := statements.statement_json
                ) ORDER BY statements.statement_id)
                    FILTER (
                        WHERE statements.policy_eval_type = 'permissions_boundary'
                    ),
                []
            )
        ))::VARCHAR AS program
    FROM native_evaluation_principal_batch principals
    LEFT JOIN __SCHEMA__.principal_condition_context context
      ON context.principal_arn = principals.principal_arn
    LEFT JOIN (
        SELECT DISTINCT principal_arn
        FROM __SCHEMA__.permission_boundary_policies
        WHERE policy_document IS NOT NULL
    ) boundaries
      ON boundaries.principal_arn = principals.principal_arn
    LEFT JOIN statements
      ON statements.principal_arn = principals.principal_arn
    GROUP BY
        principals.principal_id,
        principals.account_principal_id,
        principals.principal_arn,
        principals.principal_account_id,
        boundaries.principal_arn,
        context.account_id,
        context.org_id,
        context.org_path,
        context.principal_type,
        context.userid,
        context.username,
        context.tags,
        context.principal_tags_known
)
SELECT
    principal_id,
    account_principal_id,
    principal_arn,
    principal_account_id,
    program
FROM programs
ORDER BY principal_account_id, account_principal_id;

