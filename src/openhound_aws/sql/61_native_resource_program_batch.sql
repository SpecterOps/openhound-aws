-- Convert the independent sources for each resource into the same statement-program
-- shape used by IAM-style policies. A request selects one source by its local ID.
CREATE OR REPLACE TEMP TABLE native_authorization_source_programs AS
SELECT
    resource_id,
    list(struct_pack(
        statement_id := statement_id,
        evaluation_type := evaluation_type,
        evaluation_scope := evaluation_scope,
        policy_identifier := NULL::VARCHAR,
        policy_version := NULL::VARCHAR,
        has_condition := condition IS NOT NULL,
        statement := json_object(
            'Effect',
            'Allow',
            'Condition',
            condition
        )
    ) ORDER BY source_id) AS authorization_sources
FROM native_authorization_sources
WHERE resource_id IN (SELECT target_id FROM native_resource_target_batch)
GROUP BY resource_id;

-- Serialize one Rust resource program per evaluation target. It contains resource
-- condition context, applicable IAM-style resource policies, and independent sources.
-- partition_id groups at most native_resource_partition_size() programs per Rust call.
INSERT INTO __SCHEMA__.native_resource_programs
SELECT
    targets.target_id AS resource_id,
    (targets.target_id // native_resource_partition_size())::UINTEGER
        AS partition_id,
    to_json(struct_pack(
        arn := targets.arn,
        account_id := targets.owning_account_id,
        resource_type := targets.resource_type,
        context := struct_pack(
            "values" := json_object(
                'aws:resourceaccount',
                CASE WHEN targets.owning_account_id IS NOT NULL
                     THEN json_array(targets.owning_account_id) ELSE NULL END,
                'aws:resourceorgid',
                CASE WHEN organizations.org_id IS NOT NULL
                     THEN json_array(organizations.org_id) ELSE NULL END,
                'aws:resourceorgpaths',
                CASE WHEN organizations.org_path IS NOT NULL
                     THEN json_array(organizations.org_path) ELSE NULL END
            ),
            principal_tags := json('{}'),
            principal_tags_known := false,
            resource_tags := coalesce((
                SELECT json_group_object(
                    lower(tags.value->>'$.Key'),
                    json_array(tags.value->>'$.Value')
                )
                FROM json_each(
                    CASE WHEN resource_context.resource_tags_known
                         THEN resource_context.tags ELSE json('[]') END
                ) tags
            ), json('{}')),
            resource_tags_known := coalesce(
                resource_context.resource_tags_known,
                false
            )
        ),
        resource_policies := coalesce(
            list(struct_pack(
                statement_id := policies.statement_id,
                evaluation_type := policies.policy_eval_type,
                evaluation_scope := policies.policy_resource_arn,
                policy_identifier := policies.policy_resource_arn,
                policy_version := policies.policy_version,
                statement := policies.statement_json
            ) ORDER BY policies.statement_id)
                FILTER (WHERE policies.statement_id IS NOT NULL),
            []
        ),
        authorization_sources := coalesce(
            source_programs.authorization_sources,
            []
        )
    ))::VARCHAR AS program
FROM native_resource_target_batch targets
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = targets.owning_account_id
LEFT JOIN __SCHEMA__.resource_condition_context resource_context
  ON resource_context.resource_arn = targets.arn
LEFT JOIN __SCHEMA__.resource_policy_statements policies
  ON policies.policy_resource_arn = targets.arn
  OR starts_with(targets.arn, policies.policy_resource_arn || '/')
LEFT JOIN native_authorization_source_programs source_programs
  ON source_programs.resource_id = targets.target_id
GROUP BY
    targets.target_id,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type,
    organizations.org_id,
    organizations.org_path,
    resource_context.resource_tags_known,
    resource_context.tags,
    source_programs.authorization_sources
ORDER BY resource_id;
