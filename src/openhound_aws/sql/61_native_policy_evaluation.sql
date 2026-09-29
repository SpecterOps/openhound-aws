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

-- Serialize one generic Rust principal program per referenced principal. Each program
-- contains principal condition context, identity statements, and boundary statements;
-- account-local IDs let conversion address the compact program arrays directly.
CREATE OR REPLACE TABLE __SCHEMA__.native_principal_programs AS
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

-- Serialize effective SCP and RCP programs per target account. required_scopes tells
-- Rust which organization attachment scopes must each contribute an Allow.
CREATE OR REPLACE TABLE __SCHEMA__.native_organization_programs AS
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
), programs AS (
    -- Preserve statement scope and ordering so the generic evaluator can apply each
    -- organization-policy layer and return stable evidence.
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
GROUP BY resource_id;

-- Serialize one Rust resource program per evaluation target. It contains resource
-- condition context, applicable IAM-style resource policies, and independent sources.
-- partition_id groups at most native_resource_partition_size() programs per Rust call.
CREATE OR REPLACE TABLE __SCHEMA__.native_resource_programs AS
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

-- Build scalar native requests for identity-derived candidates. Statically selected
-- routes are already expanded; broad principal/action pairs are joined to their shared
-- targets here to avoid materializing that Cartesian product during phase 60.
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
    (routes.evaluation_target_id // native_resource_partition_size())::UINTEGER
        AS partition_id,
    (routes.evaluation_target_id % native_resource_partition_size())::UINTEGER
        AS partition_resource_id,
    coalesce(scp.program_id, native_no_program_id())::UINTEGER
        AS scp_program_id,
    coalesce(rcp.program_id, native_no_program_id())::UINTEGER
        AS rcp_program_id,
    native_no_program_id() AS authorization_source_id,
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

-- Duplicate selected primary requests for principal compositions. The same native
-- decision is delivered to a separate consumer without consulting resource policy.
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

-- Add requests authorized by an independent resource-policy or direct-grant source.
-- A cross-account account-root role trust still requires the caller's
-- sts:AssumeRole identity Allow. Existing exact and broad direct-grant behavior
-- remains resource-policy-only. Boundaries and resource-policy requirements are
-- explicit booleans consumed generically by Rust.
INSERT INTO __SCHEMA__.native_permission_requests
SELECT
    requests.principal_account_id,
    principals.principal_id,
    requests.action,
    action_routes.dispatch_to_resource_account,
    targets.target_id AS resource_id,
    (targets.target_id // native_resource_partition_size())::UINTEGER
        AS partition_id,
    (targets.target_id % native_resource_partition_size())::UINTEGER
        AS partition_resource_id,
    coalesce(scp.program_id, native_no_program_id())::UINTEGER
        AS scp_program_id,
    coalesce(rcp.program_id, native_no_program_id())::UINTEGER
        AS rcp_program_id,
    coalesce(sources.source_id, native_no_program_id())::UINTEGER
        AS authorization_source_id,
    requests.resource_arn AS output_arn,
    requests.resource_account_id AS output_account_id,
    requests.resource_type AS output_resource_type,
    requests.resource_has_policy,
    requests.principal_account_id IS NOT DISTINCT FROM requests.resource_account_id,
    'primary'::VARCHAR AS consumer,
    requests.resource_type = 'iam:role'
        AND requests.principal_selector_shape = 'account_root'
        AND requests.principal_account_id
            IS DISTINCT FROM requests.resource_account_id AS require_identity_allow,
    TRUE AS evaluate_resource_policy,
    requests.require_policy_allow AS require_resource_policy_allow,
    requests.boundary_mode = 'require_allow' AS require_boundary_allow
FROM native_independent_permission_requests requests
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
     IS NOT DISTINCT FROM requests.source_condition;

-- All independent candidates have now been converted into the common request table.
DROP TABLE native_independent_permission_requests;

-- Assign every request to the account conversion pass that must receive its output.
-- Cross-account service projections are copied to the resource account while the
-- principal account retains its own copy.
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

-- Renumber referenced principal programs densely within each dispatch account. This
-- makes the program list small and lets request rows carry array-local IDs.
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

-- Apply the same dispatch-account-local renumbering to referenced SCP/RCP programs.
-- The unsigned sentinel is excluded because it represents “no program”.
CREATE OR REPLACE TEMP TABLE native_account_organization_programs AS
WITH referenced_programs AS (
    SELECT DISTINCT dispatch_account_id, scp_program_id AS program_id
    FROM native_dispatch_permission_requests
    WHERE scp_program_id != native_no_program_id()

    UNION

    SELECT DISTINCT dispatch_account_id, rcp_program_id
    FROM native_dispatch_permission_requests
    WHERE rcp_program_id != native_no_program_id()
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
