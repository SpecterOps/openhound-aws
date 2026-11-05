-- Serialize one Rust resource program per evaluation target. It contains resource
-- condition context and applicable IAM-style resource policies. Independent sources
-- are attached only for the bounded request chunk during conversion.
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
        -- Independent sources stay scalar until the bounded conversion request
        -- chunk selects them. Even one KMS key can have thousands of grants.
        authorization_sources := []
    ))::VARCHAR AS program
FROM native_resource_target_batch targets
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = targets.owning_account_id
LEFT JOIN __SCHEMA__.resource_condition_context resource_context
  ON resource_context.resource_arn = targets.arn
LEFT JOIN __SCHEMA__.resource_policy_statements policies
  ON policies.policy_resource_arn = targets.arn
  OR starts_with(targets.arn, policies.policy_resource_arn || '/')
GROUP BY
    targets.target_id,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type,
    organizations.org_id,
    organizations.org_path,
    resource_context.resource_tags_known,
    resource_context.tags
ORDER BY resource_id;
