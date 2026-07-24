-- Build static condition context and reusable three-valued condition evaluation.

-- Purpose: Collect conditioned statements handled by the generic policy pipeline.
-- Inputs: Identity, boundary, and organization statement tables.
-- Output grain: One row per conditioned statement.
-- Authorization: Resource-policy conditions remain deferred to service evaluators.
-- Consumers: policy_condition_atoms.
CREATE
OR REPLACE TEMP VIEW policy_statements_with_conditions AS
        WITH statements AS (
            SELECT policy_eval_type, statement_id, principal_arn, condition
            FROM __SCHEMA__.policy_statements
            UNION ALL
            SELECT policy_eval_type, statement_id, principal_arn, condition
            FROM __SCHEMA__.permission_boundary_statements
            UNION ALL
            SELECT policy_eval_type, statement_id,
                   NULL::VARCHAR AS principal_arn, condition
            FROM __SCHEMA__.organization_policy_statements
            UNION ALL
            SELECT policy_eval_type, statement_id,
                   NULL::VARCHAR AS principal_arn, condition
            FROM __SCHEMA__.resource_policy_statements
        )
SELECT *
FROM statements
WHERE condition IS NOT NULL;

-- Purpose: Parse condition operators into set mode, base operator, and IfExists behavior.
-- Inputs: policy_statements_with_conditions and extract_condition_atoms.
-- Output grain: One row per statement/operator/context-key atom.
-- Consumers: evaluate_policy_statement_conditions.
CREATE
OR REPLACE TABLE policy_condition_atoms AS
SELECT policy_eval_type,
       statement_id,
       principal_arn,
       operator,
       nullif(
               regexp_extract(operator, '^(ForAnyValue|ForAllValues):', 1),
               ''
       )                               AS set_operator,
       regexp_replace(
               regexp_replace(operator, '^(ForAnyValue|ForAllValues):', ''),
               'IfExists$',
               ''
       )                               AS base_operator,
       ends_with(operator, 'IfExists') AS if_exists,
       context_key,
       policy_values
FROM extract_condition_atoms('policy_statements_with_conditions');

-- Purpose: Build organization-aware condition context for collected accounts.
-- Inputs: Organization entity/account mappings and organization metadata.
-- Output grain: One row per account/organization membership.
-- Consumers: Principal context, static condition evaluation, and Python statement evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.account_organization_context AS
WITH account_paths AS (
    SELECT target_account_id AS account_id,
           organization_id,
           string_agg(
               entity_id,
               '/' ORDER BY distance_to_account DESC
           ) FILTER (WHERE entity_type <> 'ACCOUNT') AS hierarchy
    FROM __SCHEMA__.organization_entity_accounts
    GROUP BY target_account_id, organization_id
)
SELECT paths.account_id,
       paths.organization_id AS org_id,
       paths.organization_id || '/' || paths.hierarchy || '/' AS org_path,
       coalesce(
           organizations.organization ->> '$.ManagementAccountId',
           organizations.organization ->> '$.MasterAccountId'
       ) AS management_account_id
FROM account_paths paths
LEFT JOIN __SCHEMA__.organizations organizations
  ON organizations.organization ->> '$.Id' = paths.organization_id;

-- Purpose: Build the statically known IAM principal condition context.
-- Inputs: Users, roles, and account organization context.
-- Output grain: One row per IAM user or role.
-- Authorization: User tags are known; role session tags are not assumed statically authoritative.
-- Consumers: SQL and Python condition evaluation plus principal inventories.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_condition_context AS
WITH principals AS (
    SELECT arn       AS principal_arn,
           account_id,
           'IAMUser' AS principal_type,
           user_name AS username,
           user_id   AS userid,
           NULL::VARCHAR AS userid_prefix,
           coalesce(
               json_extract(to_json(users), '$.tags'),
               json('[]')
           ) AS tags,
           TRUE AS principal_tags_known
    FROM __SCHEMA__.users
    UNION ALL
    SELECT arn,
           account_id,
           'AssumedRole',
           NULL::VARCHAR, NULL::VARCHAR, role_id || ':',
           coalesce(
               json_extract(to_json(roles), '$.tags'),
               json('[]')
           ),
           FALSE
    FROM __SCHEMA__.roles
)
SELECT principals.*,
       organizations.org_id,
       organizations.org_path
FROM principals
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = principals.account_id;

-- Purpose: Resolve a supported condition key from a packed request context.
-- Inputs: Condition key and principal/resource/account/tag context.
-- Output grain: One state plus zero or more resolved values.
-- Authorization: Unavailable or unsupported context resolves to unknown, never implicitly true.
-- Consumers: Condition operators and whole-value policy-variable substitution.
CREATE
OR REPLACE TEMP MACRO resolve_condition_key(
            condition_key,
            condition_context
        ) AS (
            (
                WITH classified AS (
                    SELECT
                        lower(condition_key) AS normalized_key,
                        CASE lower(condition_key)
                            WHEN 'aws:principalarn' THEN struct_extract(condition_context, 'principal_arn')
                            WHEN 'aws:principalaccount' THEN struct_extract(condition_context, 'principal_account_id')
                            WHEN 'aws:principalorgid' THEN struct_extract(condition_context, 'principal_org_id')
                            WHEN 'aws:principalorgpaths' THEN struct_extract(condition_context, 'principal_org_paths')
                            WHEN 'aws:principaltype' THEN struct_extract(condition_context, 'principal_type')
                            WHEN 'aws:username' THEN struct_extract(condition_context, 'username')
                            WHEN 'aws:userid' THEN struct_extract(condition_context, 'userid')
                            WHEN 'aws:resourceaccount' THEN struct_extract(condition_context, 'resource_account_id')
                            WHEN 'aws:resourceorgid' THEN struct_extract(condition_context, 'resource_org_id')
                            WHEN 'aws:resourceorgpaths' THEN struct_extract(condition_context, 'resource_org_paths')
                        END::VARCHAR AS resolved_value
                ), resolved AS (
                    SELECT
                        CASE
                            WHEN starts_with(normalized_key, 'aws:principaltag/')
                             AND coalesce(
                                struct_extract(condition_context, 'principal_tags_known'),
                                FALSE
                             ) THEN (
                                SELECT coalesce(
                                    list(
                                        coalesce(
                                            json_extract_string(tag.value, '$.Value'),
                                            json_extract_string(tag.value, '$.value')
                                        )
                                    ) FILTER (
                                        WHERE coalesce(
                                            json_extract_string(tag.value, '$.Value'),
                                            json_extract_string(tag.value, '$.value')
                                        ) IS NOT NULL
                                    ),
                                    []::VARCHAR[]
                                )
                                FROM json_each(
                                    coalesce(
                                        struct_extract(condition_context, 'principal_tags'),
                                        json('[]')
                                    )
                                ) tag
                                WHERE lower(
                                    coalesce(
                                        json_extract_string(tag.value, '$.Key'),
                                        json_extract_string(tag.value, '$.key')
                                    )
                                ) = lower(
                                    substring(
                                        condition_key,
                                        strpos(condition_key, '/') + 1
                                    )
                                )
                             )
                            WHEN starts_with(normalized_key, 'aws:resourcetag/')
                             AND coalesce(
                                struct_extract(condition_context, 'resource_tags_known'),
                                FALSE
                             ) THEN (
                                SELECT coalesce(
                                    list(
                                        coalesce(
                                            json_extract_string(tag.value, '$.Value'),
                                            json_extract_string(tag.value, '$.value')
                                        )
                                    ) FILTER (
                                        WHERE coalesce(
                                            json_extract_string(tag.value, '$.Value'),
                                            json_extract_string(tag.value, '$.value')
                                        ) IS NOT NULL
                                    ),
                                    []::VARCHAR[]
                                )
                                FROM json_each(
                                    coalesce(
                                        struct_extract(condition_context, 'resource_tags'),
                                        json('[]')
                                    )
                                ) tag
                                WHERE lower(
                                    coalesce(
                                        json_extract_string(tag.value, '$.Key'),
                                        json_extract_string(tag.value, '$.key')
                                    )
                                ) = lower(
                                    substring(
                                        condition_key,
                                        strpos(condition_key, '/') + 1
                                    )
                                )
                             )
                            WHEN resolved_value IS NOT NULL
                                THEN [resolved_value]::VARCHAR[]
                        END AS resolved_values,
                        CASE
                            WHEN starts_with(normalized_key, 'aws:principaltag/')
                                THEN coalesce(
                                    struct_extract(condition_context, 'principal_tags_known'),
                                    FALSE
                                )
                            WHEN starts_with(normalized_key, 'aws:resourcetag/')
                                THEN coalesce(
                                    struct_extract(condition_context, 'resource_tags_known'),
                                    FALSE
                                )
                            ELSE resolved_value IS NOT NULL
                        END AS known
                    FROM classified
                )
                SELECT struct_pack(
                    state := CASE WHEN known THEN 'present' ELSE 'unknown' END,
                    resolved_values := coalesce(resolved_values, []::VARCHAR[])
                )
                FROM resolved
            )
        );

-- Purpose: Evaluate one normalized condition atom with three-valued semantics.
-- Inputs: Operator settings, resolved request values, policy values, and request context.
-- Output grain: One true, false, or NULL/unknown result.
-- Authorization: Supports string, ARN, boolean, null, set, IfExists, and whole-value variables.
-- Consumers: evaluate_policy_statement_conditions.
CREATE
OR REPLACE TEMP MACRO evaluate_condition_operator(
            base_operator,
            set_operator,
            if_exists,
            key_resolution,
            policy_values,
            condition_context
        ) AS (
            (
                WITH operator_settings AS (
                    SELECT base_operator IN (
                        'StringNotEquals',
                        'StringNotEqualsIgnoreCase',
                        'StringNotLike',
                        'ArnNotEquals',
                        'ArnNotLike'
                    ) AS negated
                ), expected_resolutions AS (
                    SELECT
                        expected,
                        CASE
                            WHEN starts_with(
                                expected,
                                chr(36) || chr(123)
                            )
                             AND ends_with(expected, chr(125))
                             AND length(expected) > 3
                             AND NOT contains(
                                substring(expected, 3, length(expected) - 3),
                                chr(125)
                             ) THEN resolve_condition_key(
                                substring(expected, 3, length(expected) - 3),
                                condition_context
                            )
                            WHEN contains(expected, '$' || chr(123)) THEN struct_pack(
                                state := 'unknown',
                                resolved_values := []::VARCHAR[]
                            )
                            ELSE struct_pack(
                                state := 'present',
                                resolved_values := [expected]::VARCHAR[]
                            )
                        END AS resolution
                    FROM unnest(policy_values::VARCHAR[]) values(expected)
                ), expected_summary AS (
                    SELECT coalesce(
                        bool_or(
                            struct_extract(resolution, 'state') = 'unknown'
                        ),
                        FALSE
                    ) AS has_unknown
                    FROM expected_resolutions
                ), expected_values AS (
                    SELECT resolved.expected
                    FROM expected_resolutions
                    CROSS JOIN unnest(
                        struct_extract(resolution, 'resolved_values')
                    ) resolved(expected)
                ), value_results AS (
                    SELECT
                        actual,
                        coalesce(
                            bool_or(
                                CASE
                                    WHEN base_operator IN (
                                        'StringEquals',
                                        'StringNotEquals',
                                        'ArnEquals',
                                        'ArnNotEquals'
                                    ) THEN actual = expected
                                    WHEN base_operator IN (
                                        'StringEqualsIgnoreCase',
                                        'StringNotEqualsIgnoreCase',
                                        'Bool'
                                    ) THEN lower(actual) = lower(expected)
                                    WHEN base_operator IN (
                                        'StringLike',
                                        'StringNotLike',
                                        'ArnLike',
                                        'ArnNotLike'
                                    ) THEN actual GLOB expected
                                    ELSE FALSE
                                END
                            ),
                            FALSE
                        ) AS known_match,
                        expected_summary.has_unknown
                    FROM unnest(
                        struct_extract(key_resolution, 'resolved_values')
                    ) context(actual)
                    LEFT JOIN expected_values ON TRUE
                    CROSS JOIN expected_summary
                    GROUP BY actual, expected_summary.has_unknown
                ), comparison_results AS (
                    SELECT CASE
                        WHEN known_match THEN NOT operator_settings.negated
                        WHEN has_unknown THEN NULL::BOOLEAN
                        ELSE operator_settings.negated
                    END AS comparison_result
                    FROM value_results
                    CROSS JOIN operator_settings
                ), comparison_summary AS (
                    SELECT
                        count(*) FILTER (WHERE comparison_result IS TRUE) AS true_count,
                        count(*) FILTER (WHERE comparison_result IS FALSE) AS false_count,
                        count(*) FILTER (WHERE comparison_result IS NULL) AS unknown_count
                    FROM comparison_results
                )
                SELECT CASE
                    WHEN struct_extract(key_resolution, 'state') = 'unknown'
                        THEN NULL::BOOLEAN
                    WHEN base_operator = 'Null' THEN (
                        SELECT coalesce(
                            bool_or(
                                (lower(expected) = 'true') = (
                                    len(
                                        struct_extract(
                                            key_resolution,
                                            'resolved_values'
                                        )
                                    ) = 0
                                )
                            ),
                            FALSE
                        )
                        FROM unnest(policy_values::VARCHAR[]) values(expected)
                    )
                    WHEN base_operator NOT IN (
                        'StringEquals',
                        'StringNotEquals',
                        'StringEqualsIgnoreCase',
                        'StringNotEqualsIgnoreCase',
                        'StringLike',
                        'StringNotLike',
                        'ArnEquals',
                        'ArnNotEquals',
                        'ArnLike',
                        'ArnNotLike',
                        'Bool'
                    ) THEN NULL::BOOLEAN
                    WHEN len(
                        struct_extract(key_resolution, 'resolved_values')
                    ) = 0 AND if_exists THEN TRUE
                    WHEN len(
                        struct_extract(key_resolution, 'resolved_values')
                    ) = 0 AND set_operator = 'ForAllValues' THEN TRUE
                    WHEN len(
                        struct_extract(key_resolution, 'resolved_values')
                    ) = 0 AND set_operator = 'ForAnyValue' THEN FALSE
                    WHEN len(
                        struct_extract(key_resolution, 'resolved_values')
                    ) = 0 THEN (SELECT negated FROM operator_settings)
                    WHEN set_operator = 'ForAllValues' THEN CASE
                        WHEN false_count > 0 THEN FALSE
                        WHEN unknown_count > 0 THEN NULL::BOOLEAN
                        ELSE TRUE
                    END
                    ELSE CASE
                        WHEN true_count > 0 THEN TRUE
                        WHEN unknown_count > 0 THEN NULL::BOOLEAN
                        ELSE FALSE
                    END
                END
                FROM comparison_summary
            )
        );

-- Purpose: Evaluate every condition atom and reduce them to a statement result.
-- Inputs: Candidate/statement matches plus condition atoms and static request context.
-- Output grain: The input row shape with one true, false, or unknown condition_result.
-- Authorization: Atoms are ANDed; false dominates unknown; unconditioned statements are true.
-- Consumers: Identity, boundary, SCP, and RCP statement-resolution tables.
CREATE
OR REPLACE TEMP MACRO evaluate_policy_statement_conditions(
            source_table
        ) AS TABLE (
            WITH statements AS (
                SELECT *
                FROM query_table(source_table)
            ), matched_atoms AS (
                SELECT
                    statements.principal_arn,
                    statements.principal_account_id,
                    statements.action,
                    statements.resource_arn,
                    statements.resource_account_id,
                    statements.evaluation_type,
                    statements.statement_id,
                    atoms.set_operator,
                    atoms.base_operator,
                    atoms.if_exists,
                    atoms.context_key,
                    atoms.policy_values,
                    struct_pack(
                        principal_arn := statements.principal_arn,
                        principal_account_id := statements.principal_account_id,
                        principal_org_id := principal_organization.org_id,
                        principal_org_paths := principal_organization.org_path,
                        principal_type := principal_context.principal_type,
                        username := principal_context.username,
                        userid := principal_context.userid,
                        principal_tags := principal_context.tags,
                        principal_tags_known := principal_context.principal_tags_known,
                        resource_account_id := statements.resource_account_id,
                        resource_org_id := resource_organization.org_id,
                        resource_org_paths := resource_organization.org_path,
                        resource_tags := resource_context.tags,
                        resource_tags_known := resource_context.principal_arn IS NOT NULL
                    ) AS condition_context
                FROM statements
                JOIN policy_condition_atoms atoms
                  ON atoms.policy_eval_type = statements.evaluation_type
                 AND atoms.statement_id = statements.statement_id
                LEFT JOIN __SCHEMA__.principal_condition_context principal_context
                  ON principal_context.principal_arn = statements.principal_arn
                LEFT JOIN __SCHEMA__.principal_condition_context resource_context
                  ON resource_context.principal_arn = statements.resource_arn
                LEFT JOIN __SCHEMA__.account_organization_context principal_organization
                  ON principal_organization.account_id = statements.principal_account_id
                LEFT JOIN __SCHEMA__.account_organization_context resource_organization
                  ON resource_organization.account_id = statements.resource_account_id
                WHERE statements.condition IS NOT NULL
            ), atom_results AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id,
                    evaluate_condition_operator(
                        base_operator,
                        set_operator,
                        if_exists,
                        resolve_condition_key(context_key, condition_context),
                        policy_values,
                        condition_context
                    ) AS atom_result
                FROM matched_atoms
            ), conditioned_statements AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id,
                    CASE
                        WHEN count(*) FILTER (WHERE atom_result IS FALSE) > 0
                            THEN FALSE
                        WHEN count(*) FILTER (WHERE atom_result IS NULL) > 0
                            THEN NULL::BOOLEAN
                        ELSE TRUE
                    END AS condition_result
                FROM atom_results
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id
            )
            SELECT
                statements.*,
                CASE
                    WHEN statements.condition IS NULL THEN TRUE
                    ELSE conditioned.condition_result
                END AS condition_result
            FROM statements
            LEFT JOIN conditioned_statements conditioned
              ON conditioned.principal_arn = statements.principal_arn
             AND conditioned.action = statements.action
             AND conditioned.resource_arn = statements.resource_arn
             AND conditioned.evaluation_type = statements.evaluation_type
             AND conditioned.statement_id = statements.statement_id
        );
