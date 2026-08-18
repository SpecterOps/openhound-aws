-- Persist conversion-ready native evaluation batches. DuckDB resolves policy
-- attachments, selectors, concrete targets, and organization-policy scope;
-- it does not make an authorization decision in this phase.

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
SEMI JOIN direct_grant_requests requests
  ON requests.principal_arn = dimensions.principal_arn
 AND requests.principal_account_id
     IS NOT DISTINCT FROM dimensions.principal_account_id
 AND (
      (
          requests.require_policy_allow
          AND requests.resource_type IN (
              'iam:role',
              'kms:key',
              'lambda:function'
          )
      )
      OR requests.source_evaluation_type IS NOT NULL
 );

CREATE OR REPLACE TABLE __SCHEMA__.native_principal_programs AS
WITH statements AS (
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
    SELECT
        principals.principal_id,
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
    FROM native_evaluation_principals principals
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
    (row_number() OVER (
        PARTITION BY principal_account_id ORDER BY principal_id
    ) - 1)::UINTEGER AS account_principal_id,
    principal_arn,
    principal_account_id,
    program
FROM programs
ORDER BY principal_account_id, account_principal_id;

CREATE OR REPLACE TABLE __SCHEMA__.native_organization_programs AS
WITH scopes AS (
    SELECT
        policy_eval_type,
        target_account_id,
        list(DISTINCT attachment_target_id ORDER BY attachment_target_id)
            AS required_scopes
    FROM __SCHEMA__.effective_organization_policy_accounts
    WHERE policy_document IS NOT NULL
      AND policy_eval_type IN ('scp', 'rcp')
    GROUP BY policy_eval_type, target_account_id
), programs AS (
    SELECT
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
        scopes.policy_eval_type,
        scopes.target_account_id,
        scopes.required_scopes
)
SELECT
    (row_number() OVER (
        ORDER BY policy_eval_type, target_account_id
    ) - 1)::UINTEGER AS program_id,
    policy_eval_type,
    target_account_id,
    to_json(struct_pack(
        scopes := required_scopes,
        statements := statements
    ))::VARCHAR AS program
FROM programs
ORDER BY program_id;

CREATE OR REPLACE TEMP TABLE native_authorization_sources AS
WITH sources AS (
    SELECT DISTINCT
        targets.target_id AS resource_id,
        requests.source_evaluation_type AS evaluation_type,
        requests.policy_resource_arn AS evaluation_scope,
        requests.source_statement_id AS statement_id,
        requests.source_condition AS condition
    FROM direct_grant_requests requests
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
GROUP BY resource_id;

CREATE OR REPLACE TABLE __SCHEMA__.native_resource_programs AS
SELECT
    targets.target_id AS resource_id,
    (targets.target_id // 512)::UINTEGER AS partition_id,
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
FROM permission_target_dimensions targets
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

CREATE OR REPLACE TABLE __SCHEMA__.native_permission_requests AS
WITH resolved_routes AS (
    SELECT
        routes.principal_id,
        routes.action_id,
        routes.evaluation_target_id,
        routes.output_resource_id,
        routes.evaluation_account_id,
        routes.resource_has_policy,
        routes.same_account
    FROM __SCHEMA__.identity_candidate_routes routes

    UNION ALL

    SELECT
        principals.principal_id,
        routes.action_id,
        routes.evaluation_target_id,
        routes.output_resource_id,
        routes.evaluation_account_id,
        routes.resource_has_policy,
        routes.output_account_id IS NULL
            OR principals.principal_account_id = routes.output_account_id
            AS same_account
    FROM __SCHEMA__.identity_broad_route_targets routes
    JOIN __SCHEMA__.identity_broad_principal_actions principals USING (action_id)
    WHERE NOT routes.requires_same_principal_account
       OR principals.principal_account_id = routes.evaluation_account_id
)
SELECT
    principal_programs.principal_account_id,
    principal_programs.principal_id,
    actions.action,
    action_routes.dispatch_to_resource_account,
    routes.evaluation_target_id AS resource_id,
    (routes.evaluation_target_id // 512)::UINTEGER AS partition_id,
    (routes.evaluation_target_id % 512)::UINTEGER AS partition_resource_id,
    coalesce(scp.program_id, 4294967295)::UINTEGER AS scp_program_id,
    coalesce(rcp.program_id, 4294967295)::UINTEGER AS rcp_program_id,
    4294967295::UINTEGER AS authorization_source_id,
    output_resources.resource_arn AS output_arn,
    output_resources.resource_account_id AS output_account_id,
    output_resources.resource_type AS output_resource_type,
    routes.resource_has_policy,
    routes.same_account,
    'primary'::VARCHAR AS consumer,
    TRUE AS require_identity_allow,
    action_routes.resource_policy_mode != 'none'
        AS evaluate_resource_policy,
    (
        action_routes.resource_policy_mode = 'require_allow'
        OR (
            action_routes.resource_policy_mode = 'cross_account_allow'
            AND NOT routes.same_account
        )
    ) AS require_resource_policy_allow,
    FALSE AS require_boundary_allow
FROM resolved_routes routes
JOIN __SCHEMA__.native_principal_programs principal_programs
  ON principal_programs.principal_id = routes.principal_id
JOIN __SCHEMA__.identity_route_actions actions
  ON actions.action_id = routes.action_id
JOIN __SCHEMA__.action_routes action_routes
  ON action_routes.action = actions.action
JOIN __SCHEMA__.identity_route_resources output_resources
  ON output_resources.resource_id = routes.output_resource_id
LEFT JOIN __SCHEMA__.native_organization_programs scp
  ON scp.policy_eval_type = 'scp'
 AND scp.target_account_id = principal_programs.principal_account_id
LEFT JOIN __SCHEMA__.native_organization_programs rcp
  ON rcp.policy_eval_type = 'rcp'
 AND rcp.target_account_id = routes.evaluation_account_id;

INSERT INTO __SCHEMA__.native_permission_requests
SELECT
    requests.principal_account_id,
    requests.principal_id,
    requests.action,
    FALSE AS dispatch_to_resource_account,
    requests.resource_id,
    requests.partition_id,
    requests.partition_resource_id,
    requests.scp_program_id,
    requests.rcp_program_id,
    requests.authorization_source_id,
    requests.output_arn,
    requests.output_account_id,
    requests.output_resource_type,
    requests.resource_has_policy,
    requests.same_account,
    'principal'::VARCHAR AS consumer,
    TRUE AS require_identity_allow,
    FALSE AS evaluate_resource_policy,
    FALSE AS require_resource_policy_allow,
    FALSE AS require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests
SEMI JOIN __SCHEMA__.principal_evaluation_actions actions
  ON actions.action = requests.action
WHERE requests.consumer = 'primary';

INSERT INTO __SCHEMA__.native_permission_requests
SELECT
    requests.principal_account_id,
    principals.principal_id,
    requests.action,
    action_routes.dispatch_to_resource_account,
    targets.target_id AS resource_id,
    (targets.target_id // 512)::UINTEGER AS partition_id,
    (targets.target_id % 512)::UINTEGER AS partition_resource_id,
    coalesce(scp.program_id, 4294967295)::UINTEGER AS scp_program_id,
    coalesce(rcp.program_id, 4294967295)::UINTEGER AS rcp_program_id,
    coalesce(sources.source_id, 4294967295)::UINTEGER
        AS authorization_source_id,
    requests.resource_arn AS output_arn,
    requests.resource_account_id AS output_account_id,
    requests.resource_type AS output_resource_type,
    requests.resource_has_policy,
    requests.principal_account_id IS NOT DISTINCT FROM requests.resource_account_id,
    'primary'::VARCHAR AS consumer,
    FALSE AS require_identity_allow,
    TRUE AS evaluate_resource_policy,
    requests.require_policy_allow AS require_resource_policy_allow,
    requests.boundary_mode = 'require_allow' AS require_boundary_allow
FROM direct_grant_requests requests
JOIN __SCHEMA__.native_principal_programs principals
  ON principals.principal_arn = requests.principal_arn
 AND principals.principal_account_id
     IS NOT DISTINCT FROM requests.principal_account_id
JOIN permission_target_dimensions targets
  ON targets.arn = requests.evaluation_arn
 AND targets.resource_type = requests.resource_type
JOIN __SCHEMA__.action_routes action_routes
  ON action_routes.action = requests.action
LEFT JOIN __SCHEMA__.native_organization_programs scp
  ON scp.policy_eval_type = 'scp'
 AND scp.target_account_id = requests.principal_account_id
LEFT JOIN __SCHEMA__.native_organization_programs rcp
  ON rcp.policy_eval_type = 'rcp'
 AND rcp.target_account_id = requests.resource_account_id
LEFT JOIN native_authorization_sources sources
  ON sources.resource_id = targets.target_id
 AND sources.evaluation_type
     IS NOT DISTINCT FROM requests.source_evaluation_type
 AND sources.evaluation_scope
     IS NOT DISTINCT FROM requests.policy_resource_arn
 AND sources.statement_id
     IS NOT DISTINCT FROM requests.source_statement_id
 AND sources.condition
     IS NOT DISTINCT FROM requests.source_condition
WHERE (
    requests.require_policy_allow
    AND requests.resource_type IN ('iam:role', 'kms:key', 'lambda:function')
  )
  OR requests.source_evaluation_type IS NOT NULL;

CREATE OR REPLACE TEMP TABLE native_dispatch_permission_requests AS
SELECT
    principal_account_id AS dispatch_account_id,
    principal_account_id,
    principal_id,
    action,
    dispatch_to_resource_account,
    resource_id,
    partition_id,
    partition_resource_id,
    scp_program_id,
    rcp_program_id,
    authorization_source_id,
    output_arn,
    output_account_id,
    output_resource_type,
    resource_has_policy,
    same_account,
    consumer,
    require_identity_allow,
    evaluate_resource_policy,
    require_resource_policy_allow,
    require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests

UNION ALL

SELECT
    output_account_id AS dispatch_account_id,
    principal_account_id,
    principal_id,
    action,
    dispatch_to_resource_account,
    resource_id,
    partition_id,
    partition_resource_id,
    scp_program_id,
    rcp_program_id,
    authorization_source_id,
    output_arn,
    output_account_id,
    output_resource_type,
    resource_has_policy,
    same_account,
    consumer,
    require_identity_allow,
    evaluate_resource_policy,
    require_resource_policy_allow,
    require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests
WHERE dispatch_to_resource_account
  AND output_account_id IS NOT NULL
  AND output_account_id != principal_account_id;

CREATE OR REPLACE TEMP TABLE native_dispatch_principal_programs AS
WITH referenced_principals AS (
    SELECT DISTINCT dispatch_account_id, principal_id
    FROM native_dispatch_permission_requests
)
SELECT
    referenced.dispatch_account_id,
    referenced.principal_id,
    (row_number() OVER (
        PARTITION BY referenced.dispatch_account_id
        ORDER BY referenced.principal_id
    ) - 1)::UINTEGER AS dispatch_principal_id,
    programs.program
FROM referenced_principals referenced
JOIN __SCHEMA__.native_principal_programs programs USING (principal_id);

CREATE OR REPLACE TEMP TABLE native_account_organization_programs AS
WITH referenced_programs AS (
    SELECT DISTINCT dispatch_account_id, scp_program_id AS program_id
    FROM native_dispatch_permission_requests
    WHERE scp_program_id != 4294967295

    UNION

    SELECT DISTINCT dispatch_account_id, rcp_program_id
    FROM native_dispatch_permission_requests
    WHERE rcp_program_id != 4294967295
)
SELECT
    referenced.dispatch_account_id,
    referenced.program_id,
    (row_number() OVER (
        PARTITION BY referenced.dispatch_account_id
        ORDER BY referenced.program_id
    ) - 1)::UINTEGER AS account_program_id,
    programs.program
FROM referenced_programs referenced
JOIN __SCHEMA__.native_organization_programs programs USING (program_id);

CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_batches AS
WITH principal_headers AS (
    SELECT
        dispatch_account_id,
        list(program ORDER BY dispatch_principal_id) AS principal_programs
    FROM native_dispatch_principal_programs
    GROUP BY dispatch_account_id
), organization_headers AS (
    SELECT
        dispatch_account_id,
        list(program ORDER BY account_program_id) AS organization_programs
    FROM native_account_organization_programs
    GROUP BY dispatch_account_id
), resource_batches AS (
    SELECT
        partition_id,
        list(program ORDER BY resource_id) AS resource_programs
    FROM __SCHEMA__.native_resource_programs
    GROUP BY partition_id
), request_batches AS (
    SELECT
        requests.dispatch_account_id,
        requests.partition_id,
        list(struct_pack(
            principal_id := principals.dispatch_principal_id,
            action := requests.action,
            resource_id := requests.partition_resource_id,
            scp_program_id := coalesce(
                scp.account_program_id,
                4294967295
            )::UINTEGER,
            rcp_program_id := coalesce(
                rcp.account_program_id,
                4294967295
            )::UINTEGER,
            authorization_source_id := requests.authorization_source_id,
            output_arn := requests.output_arn,
            output_account_id := requests.output_account_id,
            output_resource_type := requests.output_resource_type,
            resource_has_policy := requests.resource_has_policy,
            same_account := requests.same_account,
            consumer := requests.consumer,
            require_identity_allow := requests.require_identity_allow,
            evaluate_resource_policy := requests.evaluate_resource_policy,
            require_resource_policy_allow := requests.require_resource_policy_allow,
            require_boundary_allow := requests.require_boundary_allow
        ) ORDER BY
            requests.partition_resource_id,
            requests.principal_id,
            requests.action,
            requests.output_arn
        ) AS requests
    FROM native_dispatch_permission_requests requests
    JOIN native_dispatch_principal_programs principals
      ON principals.dispatch_account_id = requests.dispatch_account_id
     AND principals.principal_id = requests.principal_id
    LEFT JOIN native_account_organization_programs scp
      ON scp.dispatch_account_id = requests.dispatch_account_id
     AND scp.program_id = requests.scp_program_id
    LEFT JOIN native_account_organization_programs rcp
      ON rcp.dispatch_account_id = requests.dispatch_account_id
     AND rcp.program_id = requests.rcp_program_id
    GROUP BY requests.dispatch_account_id, requests.partition_id
), numbered AS (
    SELECT
        requests.dispatch_account_id,
        requests.partition_id,
        requests.requests,
        row_number() OVER (
            PARTITION BY requests.dispatch_account_id
            ORDER BY requests.partition_id
        ) AS account_partition_number
    FROM request_batches requests
)
SELECT
    batches.dispatch_account_id AS account_id,
    batches.partition_id,
    CASE WHEN batches.account_partition_number = 1
         THEN principals.principal_programs ELSE NULL END
        AS principal_programs,
    CASE WHEN batches.account_partition_number = 1
         THEN organizations.organization_programs ELSE NULL END
        AS organization_programs,
    resources.resource_programs,
    batches.requests
FROM numbered batches
JOIN principal_headers principals USING (dispatch_account_id)
LEFT JOIN organization_headers organizations USING (dispatch_account_id)
JOIN resource_batches resources USING (partition_id)
ORDER BY account_id, partition_id;

DROP TABLE native_account_organization_programs;
DROP TABLE native_dispatch_principal_programs;
DROP TABLE native_dispatch_permission_requests;
DROP TABLE native_authorization_source_programs;
DROP TABLE native_authorization_sources;
DROP TABLE __SCHEMA__.native_principal_programs;
DROP TABLE __SCHEMA__.native_organization_programs;
DROP TABLE __SCHEMA__.native_resource_programs;
DROP TABLE __SCHEMA__.native_permission_requests;
DROP TABLE native_evaluation_principals;
DROP TABLE __SCHEMA__.identity_route_principals;
DROP TABLE __SCHEMA__.identity_route_actions;
DROP TABLE __SCHEMA__.identity_route_resources;
DROP TABLE __SCHEMA__.identity_candidate_routes;
DROP TABLE __SCHEMA__.identity_broad_principal_actions;
DROP TABLE __SCHEMA__.identity_broad_route_targets;
