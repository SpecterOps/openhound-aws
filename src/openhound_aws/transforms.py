from pathlib import Path

import duckdb

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actionsv2.json"


def create_action_catalog(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Create lean action lookup table for policy evaluation."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_catalog AS (select * from read_json_auto('{AWS_ACTIONS_PATH}'))
        """
    )


def create_action_catalog_eval(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create lean action lookup table for policy evaluation."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_catalog_eval AS
        SELECT
            alias,
            lower(alias) AS alias_lower,
            lower(service) AS service_lower
        FROM {schema}.action_catalog
        WHERE alias IS NOT NULL
          AND service IS NOT NULL
        """
    )


def create_resources_with_identities(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create unified resource table for permission matching and existing lookups."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resources_with_identities AS
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service,
            lower(service) AS service_lower
        FROM {schema}.resources

        UNION ALL

        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM {schema}.groups

        UNION ALL

        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM {schema}.users

        UNION ALL

        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM {schema}.roles

        UNION ALL

        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM {schema}.policies
        """
    )


def ensure_permission_boundaries_table(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Ensure sparse permissions boundary input exists when no rows were collected."""
    con.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {schema}.permission_boundaries (
            principal_type VARCHAR,
            principal_name VARCHAR,
            principal_arn VARCHAR,
            boundary_policy_arn VARCHAR,
            boundary_policy_type VARCHAR,
            account_id VARCHAR
        )
        """
    )


def create_principal_policies(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Materialize identity and permissions boundary policy documents for principals."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.principal_policies AS
        SELECT
            'inline' AS policy_source,
            'identity' AS policy_eval_type,
            ip.entity_type AS principal_type,
            ip.entity_name AS principal_name,
            ip.entity_arn AS principal_arn,
            ip.policy_name,
            NULL AS policy_arn,
            ip.entity_arn || '/inline-policy/' || ip.policy_name AS policy_identifier,
            ip.account_id,
            to_json(ip.policy_document) AS policy_document
        FROM {schema}.inline_policies ip
        WHERE ip.entity_type IN ('User', 'Role')

        UNION ALL

        SELECT
            'managed' AS policy_source,
            'identity' AS policy_eval_type,
            pa.entity_type AS principal_type,
            pa.entity_name AS principal_name,
            pa.entity_arn AS principal_arn,
            p.policy_name,
            pa.policy_arn,
            pa.policy_arn AS policy_identifier,
            pa.account_id,
            to_json(p.policy_document) AS policy_document
        FROM {schema}.policy_attachments pa
        LEFT JOIN {schema}.policies p
            ON p.arn = pa.policy_arn
        WHERE pa.entity_type IN ('User', 'Role')

        UNION ALL

        SELECT
            'group_inline' AS policy_source,
            'identity' AS policy_eval_type,
            'User' AS principal_type,
            ugm.user_name AS principal_name,
            ugm.user_arn AS principal_arn,
            ip.policy_name,
            NULL AS policy_arn,
            ugm.group_arn || '/inline-policy/' || ip.policy_name AS policy_identifier,
            ugm.account_id,
            to_json(ip.policy_document) AS policy_document
        FROM {schema}.user_group_memberships ugm
        JOIN {schema}.inline_policies ip
            ON ip.entity_type = 'Group'
           AND ip.entity_arn = ugm.group_arn

        UNION ALL

        SELECT
            'group_managed' AS policy_source,
            'identity' AS policy_eval_type,
            'User' AS principal_type,
            ugm.user_name AS principal_name,
            ugm.user_arn AS principal_arn,
            p.policy_name,
            pa.policy_arn,
            ugm.group_arn || '/managed-policy/' || pa.policy_arn AS policy_identifier,
            ugm.account_id,
            to_json(p.policy_document) AS policy_document
        FROM {schema}.user_group_memberships ugm
        JOIN {schema}.policy_attachments pa
            ON pa.entity_type = 'Group'
           AND pa.entity_arn = ugm.group_arn
        LEFT JOIN {schema}.policies p
            ON p.arn = pa.policy_arn

        UNION ALL

        SELECT
            'permissions_boundary' AS policy_source,
            'permissions_boundary' AS policy_eval_type,
            pb.principal_type,
            pb.principal_name,
            pb.principal_arn,
            p.policy_name,
            pb.boundary_policy_arn AS policy_arn,
            pb.boundary_policy_arn AS policy_identifier,
            pb.account_id,
            to_json(p.policy_document) AS policy_document
        FROM {schema}.permission_boundaries pb
        LEFT JOIN {schema}.policies p
            ON p.arn = pb.boundary_policy_arn
        """
    )


def create_policy_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create one row per IAM policy statement."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.policy_statements AS
        WITH policy_statements AS (
            SELECT
                principal_policies.policy_source || ':' ||
                    principal_policies.principal_arn || ':' ||
                    principal_policies.policy_identifier ||
                    ':' || CAST(statement.key AS VARCHAR) AS statement_id,
                principal_policies.policy_eval_type,
                principal_policies.principal_arn,
                principal_policies.policy_identifier,
                statement.value AS statement_json
            FROM {schema}.principal_policies,
                 json_each(
                     CASE
                         WHEN json_type(policy_document, '$.Statement') = 'ARRAY'
                             THEN json_extract(policy_document, '$.Statement')
                         WHEN json_type(policy_document, '$.Statement') = 'OBJECT'
                             THEN json_array(json_extract(policy_document, '$.Statement'))
                         ELSE CAST('[]' AS JSON)
                     END
                 ) AS statement
            WHERE policy_document IS NOT NULL
        )
        SELECT
            statement_id,
            policy_eval_type,
            principal_arn,
            policy_identifier,
            statement_json,
            statement_json ->> '$.Effect' AS effect,
            CASE
                WHEN json_type(statement_json, '$.Condition') IS NOT NULL
                 AND json_type(statement_json, '$.Condition') != 'NULL'
                    THEN statement_json ->> '$.Condition'
                ELSE NULL
            END AS condition
        FROM policy_statements
        """
    )


def create_resource_policies(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Materialize collected resource-based policy documents."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resource_policies AS
        SELECT
            's3' AS resource_service,
            's3_bucket_policy' AS policy_source,
            bucket_arn AS resource_arn,
            account_id AS resource_account_id,
            region AS resource_region,
            to_json(policy) AS policy_document
        FROM {schema}.s3_bucket_policies
        WHERE policy IS NOT NULL

        UNION ALL

        SELECT
            'lambda' AS resource_service,
            'lambda_function_policy' AS policy_source,
            function_arn AS resource_arn,
            account_id AS resource_account_id,
            region AS resource_region,
            CASE
                WHEN json_type(policy, '$.Policy') = 'VARCHAR'
                    THEN CAST(json_extract_string(policy, '$.Policy') AS JSON)
                WHEN json_type(policy, '$.Policy') IS NOT NULL
                 AND json_type(policy, '$.Policy') != 'NULL'
                    THEN json_extract(policy, '$.Policy')
                ELSE to_json(policy)
            END AS policy_document
        FROM {schema}.lambda_functions
        WHERE policy IS NOT NULL
        """
    )


def create_resource_policy_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create one row per resource-based policy statement."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resource_policy_statements AS
        SELECT
            rp.policy_source || ':' || rp.resource_arn || ':' ||
                CAST(statement.key AS VARCHAR) AS statement_id,
            rp.policy_source,
            rp.resource_service,
            rp.resource_arn,
            rp.resource_account_id,
            rp.resource_region,
            statement.value AS statement_json
        FROM {schema}.resource_policies rp,
             json_each(
                 CASE
                     WHEN json_type(rp.policy_document, '$.Statement') = 'ARRAY'
                         THEN json_extract(rp.policy_document, '$.Statement')
                     WHEN json_type(rp.policy_document, '$.Statement') = 'OBJECT'
                         THEN json_array(json_extract(rp.policy_document, '$.Statement'))
                     ELSE CAST('[]' AS JSON)
                 END
             ) AS statement
        WHERE rp.policy_document IS NOT NULL
        """
    )


def create_normalized_principal_permission_sets(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Normalize Action/NotAction and Resource/NotResource statements into permission arrays."""
    con.execute(
        f"""
            CREATE OR REPLACE TABLE {schema}.normalized_principal_permission_sets AS
            WITH
                statement_selectors AS (
                    SELECT
                        *,
                        json_type(statement_json, '$.Action') IS NOT NULL
                            AND json_type(statement_json, '$.Action') != 'NULL' AS has_action,
                        json_type(statement_json, '$.NotAction') IS NOT NULL
                            AND json_type(statement_json, '$.NotAction') != 'NULL' AS has_not_action,
                        json_type(statement_json, '$.Resource') IS NOT NULL
                            AND json_type(statement_json, '$.Resource') != 'NULL' AS has_resource,
                        json_type(statement_json, '$.NotResource') IS NOT NULL
                            AND json_type(statement_json, '$.NotResource') != 'NULL' AS has_not_resource
                    FROM {schema}.policy_statements
                ),
                statement_shapes AS (
                    SELECT
                        *,
                        CASE
                            WHEN has_action AND has_not_action THEN 'InvalidActionSelector'
                            WHEN has_resource AND has_not_resource THEN 'InvalidResourceSelector'
                            WHEN has_action AND has_resource THEN 'ActionResource'
                            WHEN has_action AND has_not_resource THEN 'ActionNotResource'
                            WHEN has_not_action AND has_resource THEN 'NotActionResource'
                            WHEN has_not_action AND has_not_resource THEN 'NotActionNotResource'
                            ELSE 'Unsupported'
                        END AS statement_shape
                    FROM statement_selectors
                ),
                action_patterns AS (
                    SELECT
                        statement_id,
                        json_extract_string(action.value, '$') AS action_pattern,
                        lower(json_extract_string(action.value, '$')) AS action_pattern_lower
                    FROM statement_shapes,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.Action') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.Action')
                                 WHEN has_action
                                     THEN json_array(json_extract(statement_json, '$.Action'))
                                 ELSE CAST('[]' AS JSON)
                             END
                         ) AS action
                    WHERE has_action
                ),
                not_action_patterns AS (
                    SELECT
                        statement_id,
                        json_extract_string(not_action.value, '$') AS not_action_pattern,
                        lower(json_extract_string(not_action.value, '$')) AS not_action_pattern_lower
                    FROM statement_shapes,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.NotAction') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.NotAction')
                                 WHEN has_not_action
                                     THEN json_array(json_extract(statement_json, '$.NotAction'))
                                 ELSE CAST('[]' AS JSON)
                             END
                         ) AS not_action
                    WHERE has_not_action
                ),
                resource_patterns AS (
                    SELECT
                        statement_id,
                        json_extract_string(resource.value, '$') AS resource_pattern
                    FROM statement_shapes,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.Resource') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.Resource')
                                 WHEN has_resource
                                     THEN json_array(json_extract(statement_json, '$.Resource'))
                                 ELSE CAST('[]' AS JSON)
                             END
                         ) AS resource
                    WHERE has_resource
                ),
                not_resource_patterns AS (
                    SELECT
                        statement_id,
                        json_extract_string(not_resource.value, '$') AS not_resource_pattern
                    FROM statement_shapes,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.NotResource') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.NotResource')
                                 WHEN has_not_resource
                                     THEN json_array(json_extract(statement_json, '$.NotResource'))
                                 ELSE CAST('[]' AS JSON)
                             END
                         ) AS not_resource
                    WHERE has_not_resource
                ),
                matched_resources AS (
                    SELECT
                        ss.statement_id,
                        r.arn AS resource_arn,
                        r.service_lower AS resource_service_lower
                    FROM statement_shapes ss
                    JOIN {schema}.resources_with_identities r
                        ON (
                            ss.has_resource
                            AND EXISTS (
                                SELECT 1
                                FROM resource_patterns rp
                                WHERE rp.statement_id = ss.statement_id
                                  AND (
                                      rp.resource_pattern = '*'
                                      OR r.arn GLOB rp.resource_pattern
                                  )
                            )
                        )
                        OR (
                            ss.has_not_resource
                            AND NOT EXISTS (
                                SELECT 1
                                FROM not_resource_patterns nrp
                                WHERE nrp.statement_id = ss.statement_id
                                  AND (
                                      nrp.not_resource_pattern = '*'
                                      OR r.arn GLOB nrp.not_resource_pattern
                                  )
                            )
                        )
                )
            SELECT
                ss.statement_id,
                ss.policy_eval_type,
                ss.principal_arn,
                mr.resource_arn,
                ss.effect,
                ss.condition,
                ARRAY(
                    SELECT DISTINCT ac.alias
                    FROM {schema}.action_catalog_eval ac
                    WHERE ac.service_lower = mr.resource_service_lower
                      AND (
                          (
                              ss.has_action
                              AND EXISTS (
                                  SELECT 1
                                  FROM action_patterns ap
                                  WHERE ap.statement_id = ss.statement_id
                                    AND (
                                        ap.action_pattern = '*'
                                        OR ac.alias_lower GLOB ap.action_pattern_lower
                                    )
                              )
                          )
                          OR (
                              ss.has_not_action
                              AND NOT EXISTS (
                                  SELECT 1
                                  FROM not_action_patterns nap
                                  WHERE nap.statement_id = ss.statement_id
                                    AND (
                                        nap.not_action_pattern = '*'
                                        OR ac.alias_lower GLOB nap.not_action_pattern_lower
                                    )
                              )
                          )
                      )
                    ORDER BY ac.alias
                ) AS permissions
            FROM statement_shapes ss
            JOIN matched_resources mr
                ON mr.statement_id = ss.statement_id
            WHERE ss.statement_shape IN (
                'ActionResource',
                'ActionNotResource',
                'NotActionResource',
                'NotActionNotResource'
            )
              AND array_length(permissions) > 0
            """
    )


def create_principal_permission_lookup(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Aggregate normalized permission arrays per eval type and principal/resource."""
    con.execute(
        f"""
            CREATE OR REPLACE TABLE {schema}.principal_permission_lookup AS
            SELECT
                policy_eval_type,
                principal_arn,
                resource_arn,
                list_sort(
                    list_distinct(
                        flatten(
                            list(permissions) FILTER (
                                WHERE effect = 'Allow'
                            )
                        )
                    )
                ) AS allowed_permissions,
                list_sort(
                    list_distinct(
                        flatten(
                            list(permissions) FILTER (
                                WHERE effect = 'Deny'
                            )
                        )
                    )
                ) AS denied_permissions
            FROM {schema}.normalized_principal_permission_sets
            GROUP BY
                policy_eval_type,
                principal_arn,
                resource_arn
            """
    )


def create_effective_principal_permission_lookup(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create final effective permission lookup with permissions boundary intersection."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.effective_principal_permission_lookup AS
        WITH identity_effects AS (
            SELECT
                principal_arn,
                resource_arn,
                list_filter(
                    COALESCE(allowed_permissions, []::VARCHAR[]),
                    permission -> NOT list_contains(
                        COALESCE(denied_permissions, []::VARCHAR[]),
                        permission
                    )
                ) AS identity_effective_permissions
            FROM {schema}.principal_permission_lookup
            WHERE policy_eval_type = 'identity'
        ),
        boundary_effects AS (
            SELECT
                principal_arn,
                resource_arn,
                list_filter(
                    COALESCE(allowed_permissions, []::VARCHAR[]),
                    permission -> NOT list_contains(
                        COALESCE(denied_permissions, []::VARCHAR[]),
                        permission
                    )
                ) AS boundary_effective_permissions
            FROM {schema}.principal_permission_lookup
            WHERE policy_eval_type = 'permissions_boundary'
        ),
        boundary_principals AS (
            SELECT DISTINCT principal_arn
            FROM {schema}.permission_boundaries
            WHERE boundary_policy_arn IS NOT NULL
        ),
        final_permissions AS (
            SELECT
                i.principal_arn,
                i.resource_arn,
                CASE
                    WHEN bp.principal_arn IS NULL
                        THEN i.identity_effective_permissions
                    ELSE list_filter(
                        i.identity_effective_permissions,
                        permission -> list_contains(
                            COALESCE(b.boundary_effective_permissions, []::VARCHAR[]),
                            permission
                        )
                    )
                END AS effective_permissions
            FROM identity_effects i
            LEFT JOIN boundary_principals bp
                ON bp.principal_arn = i.principal_arn
            LEFT JOIN boundary_effects b
                ON b.principal_arn = i.principal_arn
               AND b.resource_arn = i.resource_arn
        )
        SELECT
            principal_arn,
            resource_arn,
            effective_permissions
        FROM final_permissions
        WHERE array_length(effective_permissions) > 0
        """
    )


def create_role_trust_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Extract assume role trust policy statements from roles."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.role_trust_statements AS
        SELECT
            r.arn,
            r.role_name,
            json_extract_string(stmt.value, '$.Effect') AS effect,
            json_extract_string(stmt.value, '$.Action') AS action,
            json_extract(stmt.value, '$.Condition') AS condition,
            json_extract(stmt.value, '$.Principal') AS principal
        FROM {schema}.roles r,
             json_each(
                 CASE
                     WHEN json_type(r.assume_role_policy_document, '$.Statement') = 'ARRAY'
                         THEN json_extract(r.assume_role_policy_document, '$.Statement')
                     WHEN json_type(r.assume_role_policy_document, '$.Statement') = 'OBJECT'
                         THEN json_array(json_extract(r.assume_role_policy_document, '$.Statement'))
                     ELSE CAST('[]' AS JSON)
                 END
             ) AS stmt
        """
    )


def create_used_policies(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Extract distinct managed policies used by attachments or boundaries."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.used_policies AS
        SELECT DISTINCT policy_arn
        FROM (
            SELECT policy_arn
            FROM {schema}.policy_attachments
            WHERE policy_arn IS NOT NULL

            UNION ALL

            SELECT boundary_policy_arn AS policy_arn
            FROM {schema}.permission_boundaries
            WHERE boundary_policy_arn IS NOT NULL
        ) AS policy_refs
        """
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Apply AWS preprocessing transformations to DuckDB."""
    create_action_catalog(con, schema)
    create_action_catalog_eval(con, schema)
    create_resources_with_identities(con, schema)
    ensure_permission_boundaries_table(con, schema)
    create_principal_policies(con, schema)
    create_policy_statements(con, schema)
    create_normalized_principal_permission_sets(con, schema)
    create_principal_permission_lookup(con, schema)
    create_effective_principal_permission_lookup(con, schema)
    create_resource_policies(con, schema)
    create_resource_policy_statements(con, schema)
    create_role_trust_statements(con, schema)
    create_used_policies(con, schema)
