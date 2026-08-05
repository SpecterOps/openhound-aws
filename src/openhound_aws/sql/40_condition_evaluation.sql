-- This phase prepares the request context used by IAM conditions, such as the
-- principal ARN, account and organization IDs, tags, and resource attributes.
-- Conditions are evaluated as TRUE, FALSE, or NULL. NULL means that SQL does
-- not have enough request context to decide safely; conversion-time Python
-- evaluators receive the original condition and resolve it when possible.

-- This query collects conditioned statements handled by the generic policy pipeline.
-- It uses identity, boundary, and organization statement tables.
-- Each output row represents one conditioned statement.
-- When evaluating access, resource-policy conditions remain deferred to service evaluators.
-- These rows are used later by policy_condition_atoms.
CREATE
OR REPLACE TEMP VIEW policy_statements_with_conditions AS
        WITH statements AS (
            SELECT
                policy_eval_type,
                statement_id,
                principal_arn,
                policy_version,
                has_condition_variables,
                condition
            FROM __SCHEMA__.policy_statements
            UNION ALL
            SELECT
                policy_eval_type,
                statement_id,
                principal_arn,
                policy_version,
                has_condition_variables,
                condition
            FROM __SCHEMA__.permission_boundary_statements
            UNION ALL
            SELECT
                policy_eval_type,
                statement_id,
                NULL::VARCHAR AS principal_arn,
                policy_version,
                has_condition_variables,
                condition
            FROM __SCHEMA__.organization_policy_statements
            UNION ALL
            SELECT
                policy_eval_type,
                statement_id,
                NULL::VARCHAR AS principal_arn,
                policy_version,
                has_condition_variables,
                condition
            FROM __SCHEMA__.resource_policy_statements
        )
SELECT
    statements.policy_eval_type,
    statements.statement_id,
    statements.principal_arn,
    statements.policy_version,
    statements.has_condition_variables,
    statements.condition
FROM statements
WHERE statements.condition IS NOT NULL;

-- This query parses condition operators into set mode, base operator, and IfExists behavior.
-- It uses policy_statements_with_conditions and extract_condition_atoms.
-- Each output row represents one statement/operator/context-key atom.
-- These rows are used later by evaluate_policy_statement_conditions.
CREATE
OR REPLACE TABLE policy_condition_atoms AS
WITH atoms AS (
    SELECT
        extracted.policy_eval_type,
        extracted.statement_id,
        extracted.principal_arn,
        extracted.policy_version,
        extracted.operator,
        nullif(
            regexp_extract(
                extracted.operator,
                '^(ForAnyValue|ForAllValues):',
                1
            ),
            ''
        ) AS set_operator,
        regexp_replace(
            regexp_replace(
                extracted.operator,
                '^(ForAnyValue|ForAllValues):',
                ''
            ),
            'IfExists$',
            ''
        ) AS base_operator,
        ends_with(extracted.operator, 'IfExists') AS if_exists,
        extracted.context_key,
        extracted.policy_values
    FROM extract_condition_atoms(
        'policy_statements_with_conditions'
    ) extracted
)
SELECT
    atoms.policy_eval_type,
    atoms.statement_id,
    atoms.principal_arn,
    atoms.policy_version,
    atoms.operator,
    atoms.set_operator,
    atoms.base_operator,
    atoms.if_exists,
    atoms.context_key,
    atoms.policy_values,
    (
        atoms.policy_version = '2012-10-17'
        AND contains(
            CAST(atoms.policy_values AS VARCHAR),
            '$' || chr(123)
        )
    ) AS uses_policy_variables,
    atoms.base_operator IN (
        'Null',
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
    ) AS operator_supported,
    CASE
        WHEN lower(atoms.context_key) IN (
            'aws:principalarn',
            'aws:principalaccount',
            'aws:resourceaccount'
        ) THEN 'request'
        WHEN lower(atoms.context_key) IN (
            'aws:principalorgid',
            'aws:principalorgpaths'
        ) THEN 'principal_organization'
        WHEN lower(atoms.context_key) IN (
            'aws:resourceorgid',
            'aws:resourceorgpaths'
        ) THEN 'resource_organization'
        WHEN lower(atoms.context_key) IN (
            'aws:principaltype',
            'aws:username',
            'aws:userid'
        )
          OR starts_with(
              lower(atoms.context_key),
              'aws:principaltag/'
          ) THEN 'principal'
        WHEN starts_with(
            lower(atoms.context_key),
            'aws:resourcetag/'
        )
          OR starts_with(
              lower(atoms.context_key),
              'ec2:resourcetag/'
          )
          OR lower(atoms.context_key) = 'ec2:managedresourceoperator'
            THEN 'resource'
        ELSE 'unsupported'
    END AS context_family
FROM atoms;

-- This query builds organization-aware condition context for collected accounts.
-- It uses organization entity/account mappings and organization metadata.
-- Each output row represents one account/organization membership.
-- These rows are used later by principal context, static condition evaluation,
-- and Python statement evaluation.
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

-- This query builds the statically known IAM principal condition context.
-- It uses Users, roles, and account organization context.
-- Each output row represents one IAM user or role.
-- When evaluating access, persistent tags collected on users and roles are known.
-- These rows are used later by SQL and Python condition evaluation plus principal inventories.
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
           TRUE
    FROM __SCHEMA__.roles
)
SELECT principals.principal_arn,
       principals.account_id,
       principals.principal_type,
       principals.username,
       principals.userid,
       principals.userid_prefix,
       principals.tags,
       principals.principal_tags_known,
       organizations.org_id,
       organizations.org_path
FROM principals
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = principals.account_id;

-- This query records tag context for collected resources whose conditions can
-- be decided during preprocessing or conversion. IAM principal resources reuse
-- the context above; EC2 instance tags come from DescribeInstances. A collected
-- resource with no tags is deliberately represented as known and empty.
CREATE
OR REPLACE TABLE __SCHEMA__.resource_condition_context AS
SELECT
    principals.principal_arn AS resource_arn,
    principals.tags,
    principals.principal_tags_known AS resource_tags_known
FROM __SCHEMA__.principal_condition_context principals
UNION ALL
SELECT
    instances.arn AS resource_arn,
    coalesce(
        json_extract(instances.instance, '$.Tags'),
        json('[]')
    ) AS tags,
    TRUE AS resource_tags_known
FROM __SCHEMA__.ec2_instances instances;

-- This query packs the statically known request context used by policy variables
-- and conditions.
-- It uses principal, organization, IAM resource, and S3 bucket context.
-- Each output row represents one context struct for a principal/resource request.
-- When evaluating access, known empty tag inventories remain distinguishable from
-- unavailable resource context.
-- These rows are used later by resource selector and condition policy-value resolution.
CREATE
OR REPLACE TEMP MACRO policy_request_context(
            request_principal_arn,
            request_principal_account_id,
            request_resource_arn,
            request_resource_account_id
        ) AS (
            struct_pack(
                principal_arn := request_principal_arn,
                principal_account_id := request_principal_account_id,
                principal_org_id := (
                    SELECT org_id
                    FROM __SCHEMA__.account_organization_context
                    WHERE account_id = request_principal_account_id
                    LIMIT 1
                ),
                principal_org_paths := (
                    SELECT org_path
                    FROM __SCHEMA__.account_organization_context
                    WHERE account_id = request_principal_account_id
                    LIMIT 1
                ),
                principal_type := (
                    SELECT principal_type
                    FROM __SCHEMA__.principal_condition_context
                    WHERE principal_arn = request_principal_arn
                    LIMIT 1
                ),
                username := (
                    SELECT username
                    FROM __SCHEMA__.principal_condition_context
                    WHERE principal_arn = request_principal_arn
                    LIMIT 1
                ),
                userid := (
                    SELECT userid
                    FROM __SCHEMA__.principal_condition_context
                    WHERE principal_arn = request_principal_arn
                    LIMIT 1
                ),
                principal_tags := coalesce(
                    (
                        SELECT tags
                        FROM __SCHEMA__.principal_condition_context
                        WHERE principal_arn = request_principal_arn
                        LIMIT 1
                    ),
                    json('[]')
                ),
                principal_tags_known := coalesce(
                    (
                        SELECT principal_tags_known
                        FROM __SCHEMA__.principal_condition_context
                        WHERE principal_arn = request_principal_arn
                        LIMIT 1
                    ),
                    FALSE
                ),
                resource_account_id := request_resource_account_id,
                resource_org_id := (
                    SELECT org_id
                    FROM __SCHEMA__.account_organization_context
                    WHERE account_id = request_resource_account_id
                    LIMIT 1
                ),
                resource_org_paths := (
                    SELECT org_path
                    FROM __SCHEMA__.account_organization_context
                    WHERE account_id = request_resource_account_id
                    LIMIT 1
                ),
                resource_tags := coalesce(
                    (
                        SELECT tags
                        FROM __SCHEMA__.resource_condition_context
                        WHERE resource_arn = request_resource_arn
                        LIMIT 1
                    ),
                    (
                        SELECT resource_tags
                        FROM __SCHEMA__.s3_bucket_authorization_context
                        WHERE bucket_arn = split_part(
                            request_resource_arn,
                            '/',
                            1
                        )
                          AND account_id = request_resource_account_id
                        LIMIT 1
                    ),
                    json('[]')
                ),
                resource_tags_known := (
                    EXISTS (
                        SELECT 1
                        FROM __SCHEMA__.resource_condition_context
                        WHERE resource_arn = request_resource_arn
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM __SCHEMA__.s3_bucket_authorization_context
                        WHERE bucket_arn = split_part(
                            request_resource_arn,
                            '/',
                            1
                        )
                          AND account_id = request_resource_account_id
                          AND resource_tags_known
                    )
                )
            )
        );

-- This query resolves a supported condition key from a packed request context.
-- It uses condition key and principal/resource/account/tag context.
-- Each output row represents one state plus zero or more resolved values.
-- When evaluating access, unavailable or unsupported context resolves to unknown, never implicitly true.
-- These rows are used later by condition operators and whole-value policy-variable substitution.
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
                            WHEN (
                                starts_with(normalized_key, 'aws:resourcetag/')
                                OR starts_with(normalized_key, 'ec2:resourcetag/')
                            )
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
                            WHEN (
                                starts_with(normalized_key, 'aws:resourcetag/')
                                OR starts_with(normalized_key, 'ec2:resourcetag/')
                                OR normalized_key = 'ec2:managedresourceoperator'
                            )
                                THEN coalesce(
                                    struct_extract(condition_context, 'resource_tags_known'),
                                    FALSE
                                )
                            ELSE resolved_value IS NOT NULL
                        END AS known
                    FROM classified
                )
                SELECT struct_pack(
                    state := CASE
                        WHEN NOT known THEN 'unknown'
                        WHEN len(coalesce(resolved_values, []::VARCHAR[])) = 0
                            THEN 'absent'
                        ELSE 'present'
                    END,
                    resolved_values := coalesce(resolved_values, []::VARCHAR[])
                )
                FROM resolved
            )
        );

-- This query evaluates one normalized atom selected for static SQL evaluation.
-- It uses Operator settings, resolved request values, policy values, and the
-- packed request context retained as one correlated value.
-- Each output row represents one true, false, or NULL/unknown result.
-- When evaluating access, the caller bypasses this macro for every variable-bearing
-- atom. Its compatibility variable branches therefore cannot resolve a policy
-- variable in the static path.
-- These rows are used later by static policy-family condition evaluation.
CREATE
OR REPLACE TEMP MACRO evaluate_static_condition_operator(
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
                                substring(
                                    expected,
                                    3,
                                    length(expected) - 3
                                ),
                                chr(125)
                             ) THEN resolve_condition_key(
                                substring(
                                    expected,
                                    3,
                                    length(expected) - 3
                                ),
                                condition_context
                            )
                            WHEN contains(expected, '$' || chr(123))
                                THEN struct_pack(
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
                        count(*) FILTER (
                            WHERE comparison_result IS TRUE
                        ) AS true_count,
                        count(*) FILTER (
                            WHERE comparison_result IS FALSE
                        ) AS false_count,
                        count(*) FILTER (
                            WHERE comparison_result IS NULL
                        ) AS unknown_count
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
                        FROM unnest(
                            policy_values::VARCHAR[]
                        ) values(expected)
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

-- This query evaluates statement conditions through disjoint context routes.
-- It uses Candidate/statement matches and normalized condition atoms.
-- Each output row contains the fixed input row shape plus one true, false, or unknown
-- condition_result.
-- When evaluating access, atoms are ANDed; false dominates unknown. Unconditioned rows
-- bypass atom and context evaluation entirely.
-- These rows are used later by identity, boundary, direct-resource, SCP, and RCP evaluation.
CREATE
OR REPLACE TEMP MACRO evaluate_policy_statement_conditions(
            source_table
        ) AS TABLE (
            WITH statements AS (
                SELECT
                    source.principal_arn,
                    source.principal_account_id,
                    source.action,
                    source.resource_arn,
                    source.resource_account_id,
                    source.resource_type,
                    source.evaluation_type,
                    source.evaluation_scope,
                    source.statement_id,
                    source.policy_identifier,
                    source.effect,
                    source.condition,
                    source.resource_selector_result
                FROM query_table(source_table) source
            ), conditioned_atoms AS (
                SELECT
                    statements.principal_arn,
                    statements.principal_account_id,
                    statements.action,
                    statements.resource_arn,
                    statements.resource_account_id,
                    statements.evaluation_type,
                    statements.evaluation_scope,
                    statements.statement_id,
                    atoms.set_operator,
                    atoms.base_operator,
                    atoms.if_exists,
                    atoms.context_key,
                    atoms.policy_values,
                    atoms.uses_policy_variables,
                    atoms.operator_supported,
                    atoms.context_family,
                    struct_pack(
                        principal_arn := statements.principal_arn,
                        principal_account_id :=
                            statements.principal_account_id,
                        principal_org_id :=
                            principal_organization.org_id,
                        principal_org_paths :=
                            principal_organization.org_path,
                        principal_type :=
                            principal_context.principal_type,
                        username := principal_context.username,
                        userid := principal_context.userid,
                        principal_tags := principal_context.tags,
                        principal_tags_known := coalesce(
                            principal_context.principal_tags_known,
                            FALSE
                        ),
                        resource_account_id :=
                            statements.resource_account_id,
                        resource_org_id :=
                            resource_organization.org_id,
                        resource_org_paths :=
                            resource_organization.org_path,
                        resource_tags := resource_context.tags,
                        resource_tags_known :=
                            coalesce(
                                resource_context.resource_tags_known,
                                FALSE
                            )
                    ) AS condition_context
                FROM statements
                JOIN policy_condition_atoms atoms
                  ON atoms.policy_eval_type = statements.evaluation_type
                 AND atoms.statement_id = statements.statement_id
                LEFT JOIN __SCHEMA__.account_organization_context
                    principal_organization
                  ON NOT atoms.uses_policy_variables
                 AND atoms.operator_supported
                 AND atoms.context_family = 'principal_organization'
                 AND principal_organization.account_id
                     = statements.principal_account_id
                LEFT JOIN __SCHEMA__.account_organization_context
                    resource_organization
                  ON NOT atoms.uses_policy_variables
                 AND atoms.operator_supported
                 AND atoms.context_family = 'resource_organization'
                 AND resource_organization.account_id
                     = statements.resource_account_id
                LEFT JOIN __SCHEMA__.principal_condition_context
                    principal_context
                  ON NOT atoms.uses_policy_variables
                 AND atoms.operator_supported
                 AND atoms.context_family = 'principal'
                 AND principal_context.principal_arn
                     = statements.principal_arn
                LEFT JOIN __SCHEMA__.resource_condition_context
                    resource_context
                  ON NOT atoms.uses_policy_variables
                 AND atoms.operator_supported
                 AND atoms.context_family = 'resource'
                 AND resource_context.resource_arn
                     = statements.resource_arn
                WHERE statements.condition IS NOT NULL
            ), atom_results AS (
                SELECT
                    atoms.principal_arn,
                    atoms.principal_account_id,
                    atoms.action,
                    atoms.resource_arn,
                    atoms.resource_account_id,
                    atoms.evaluation_type,
                    atoms.evaluation_scope,
                    atoms.statement_id,
                    CASE
                        WHEN atoms.uses_policy_variables
                          OR NOT atoms.operator_supported
                          OR atoms.context_family = 'unsupported'
                            THEN NULL::BOOLEAN
                        ELSE evaluate_static_condition_operator(
                            atoms.base_operator,
                            atoms.set_operator,
                            atoms.if_exists,
                            resolve_condition_key(
                                atoms.context_key,
                                atoms.condition_context
                            ),
                            atoms.policy_values,
                            atoms.condition_context
                        )
                    END AS atom_result
                FROM conditioned_atoms atoms
            ), conditioned_statement_results AS (
                SELECT
                    results.principal_arn,
                    results.principal_account_id,
                    results.action,
                    results.resource_arn,
                    results.resource_account_id,
                    results.evaluation_type,
                    results.evaluation_scope,
                    results.statement_id,
                    CASE
                        WHEN count(*) FILTER (
                            WHERE results.atom_result IS FALSE
                        ) > 0 THEN FALSE
                        WHEN count(*) FILTER (
                            WHERE results.atom_result IS NULL
                        ) > 0 THEN NULL::BOOLEAN
                        ELSE TRUE
                    END AS condition_result
                FROM atom_results results
                GROUP BY
                    results.principal_arn,
                    results.principal_account_id,
                    results.action,
                    results.resource_arn,
                    results.resource_account_id,
                    results.evaluation_type,
                    results.evaluation_scope,
                    results.statement_id
            )
            SELECT
                statements.principal_arn,
                statements.principal_account_id,
                statements.action,
                statements.resource_arn,
                statements.resource_account_id,
                statements.resource_type,
                statements.evaluation_type,
                statements.evaluation_scope,
                statements.statement_id,
                statements.policy_identifier,
                statements.effect,
                statements.condition,
                statements.resource_selector_result,
                statements.resource_selector_result AS condition_result
            FROM statements
            WHERE statements.condition IS NULL

            UNION ALL

            SELECT
                statements.principal_arn,
                statements.principal_account_id,
                statements.action,
                statements.resource_arn,
                statements.resource_account_id,
                statements.resource_type,
                statements.evaluation_type,
                statements.evaluation_scope,
                statements.statement_id,
                statements.policy_identifier,
                statements.effect,
                statements.condition,
                statements.resource_selector_result,
                CASE
                    WHEN statements.resource_selector_result IS FALSE
                        THEN FALSE
                    WHEN results.condition_result IS FALSE
                        THEN FALSE
                    WHEN statements.resource_selector_result IS NULL
                      OR results.condition_result IS NULL
                        THEN NULL::BOOLEAN
                    ELSE TRUE
                END AS condition_result
            FROM statements
            JOIN conditioned_statement_results results
              ON results.principal_arn = statements.principal_arn
             AND results.principal_account_id IS NOT DISTINCT FROM
                 statements.principal_account_id
             AND results.action = statements.action
             AND results.resource_arn = statements.resource_arn
             AND results.resource_account_id IS NOT DISTINCT FROM
                 statements.resource_account_id
             AND results.evaluation_type = statements.evaluation_type
             AND results.evaluation_scope IS NOT DISTINCT FROM
                 statements.evaluation_scope
             AND results.statement_id = statements.statement_id
            WHERE statements.condition IS NOT NULL
        );

-- This query applies one resource-policy selector without resolving variables in SQL.
-- It accepts one candidate/statement key and normalized selector-pattern relations.
-- Each output row represents one true, false, or unknown selector result.
-- When evaluating access, static selectors use the original GLOB path. Variable-bearing
-- selectors remain unknown here and are resolved by the Python resource-policy
-- evaluator after conversion has the complete request context.
-- These rows are used later by direct resource-policy matching phases.
CREATE
OR REPLACE TEMP MACRO resource_policy_selector_result(
            statement_id,
            candidate_resource_arn,
            has_resource_variables,
            has_resource,
            has_not_resource,
            resource_patterns_table,
            not_resource_patterns_table
        ) AS (
            CASE
                WHEN has_resource_variables
                    THEN NULL::BOOLEAN
                WHEN has_resource
                    THEN EXISTS (
                        SELECT 1
                        FROM query_table(resource_patterns_table) patterns
                        WHERE patterns.statement_id = statement_id
                          AND (
                              patterns.resource_pattern = '*'
                              OR candidate_resource_arn
                                  GLOB patterns.resource_pattern
                          )
                    )
                WHEN has_not_resource
                    THEN NOT EXISTS (
                        SELECT 1
                        FROM query_table(
                            not_resource_patterns_table
                        ) patterns
                        WHERE patterns.statement_id = statement_id
                          AND (
                              patterns.not_resource_pattern = '*'
                              OR candidate_resource_arn
                                  GLOB patterns.not_resource_pattern
                          )
                    )
                ELSE FALSE
            END
        );
