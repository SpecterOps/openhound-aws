import json
from pathlib import Path

import duckdb

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actions.json"

POLICY_EVAL_ACTIONS = [
    "sts:AssumeRole",
    "iam:PassRole",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration",
    "lambda:DeleteFunction",
    "ec2:TerminateInstances",
    "ec2:CreateImage",
    "ec2:CreateSnapshot",
    "ssm:GetParameter",
    "ssm:PutParameter",
    "ssm:DeleteParameter",
    "s3:ListBucket",
    "s3:GetObject",
    "s3:PutObject",
    "s3:DeleteObject",
    "kms:Decrypt",
]


def create_action_catalog(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Index the bundled AWS action catalog for policy action expansion.

    The source file is an envelope with an ``actions`` object shaped as
    ``{service: {ActionName: AccessLevel}}``. The resulting table is intentionally
    simple and inspectable so later policy transforms can expand ``Action`` and
    ``NotAction`` without hardcoded AWS action names.
    """
    with AWS_ACTIONS_PATH.open(encoding="utf-8") as actions_file:
        payload = json.load(actions_file)

    if not isinstance(payload, dict) or not isinstance(payload.get("actions"), dict):
        raise RuntimeError(f"Invalid AWS action catalog: {AWS_ACTIONS_PATH}")

    rows: list[tuple[str, str, str, str]] = []
    for service, actions in payload["actions"].items():
        if not isinstance(service, str) or not isinstance(actions, dict):
            raise RuntimeError(f"Invalid AWS action catalog service: {service!r}")

        normalized_service = service.lower()
        for action_name, access_level in actions.items():
            if not isinstance(action_name, str) or not isinstance(access_level, str):
                raise RuntimeError(
                    f"Invalid AWS action catalog action for service {service!r}"
                )
            rows.append(
                (
                    normalized_service,
                    action_name,
                    f"{normalized_service}:{action_name}",
                    access_level,
                )
            )

    if not rows:
        raise RuntimeError(f"AWS action catalog is empty: {AWS_ACTIONS_PATH}")

    con.execute(f"CREATE SCHEMA IF NOT EXISTS {schema}")
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_catalog (
            service VARCHAR,
            action_name VARCHAR,
            action VARCHAR,
            access_level VARCHAR
        )
        """
    )
    con.executemany(f"INSERT INTO {schema}.action_catalog VALUES (?, ?, ?, ?)", rows)


def create_resource_index(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Create an index of all collected AWS resources and IAM resources."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resource_index AS
        SELECT
            arn AS resource_arn,
            resource_type,
            lower(service) AS service,
            owning_account_id AS account_id,
            region,
            name,
            'resources' AS source_table,
            FALSE AS is_principal,
            NULL AS principal_type
        FROM {schema}.resources
        UNION ALL
        SELECT
            arn AS resource_arn,
            'iam:user' AS resource_type,
            'iam' AS service,
            account_id,
            'global' AS region,
            user_name AS name,
            'users' AS source_table,
            TRUE AS is_principal,
            'User' AS principal_type
        FROM {schema}.users
        UNION ALL
        SELECT
            arn AS resource_arn,
            'iam:group' AS resource_type,
            'iam' AS service,
            account_id,
            'global' AS region,
            group_name AS name,
            'groups' AS source_table,
            TRUE AS is_principal,
            'Group' AS principal_type
        FROM {schema}.groups
        UNION ALL
        SELECT
            arn AS resource_arn,
            'iam:role' AS resource_type,
            'iam' AS service,
            account_id,
            'global' AS region,
            role_name AS name,
            'roles' AS source_table,
            TRUE AS is_principal,
            'Role' AS principal_type
        FROM {schema}.roles
        UNION ALL
        SELECT
            arn AS resource_arn,
            'iam:policy' AS resource_type,
            'iam' AS service,
            account_id,
            'global' AS region,
            policy_name AS name,
            'policies' AS source_table,
            FALSE AS is_principal,
            NULL AS principal_type
        FROM {schema}.policies
        """
    )


def create_principal_index(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Create an index of IAM identities that can receive policies."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.principal_index AS
        SELECT
            arn AS principal_arn,
            'User' AS principal_type,
            user_name AS principal_name,
            user_id AS principal_id,
            account_id
        FROM {schema}.users
        UNION ALL
        SELECT
            arn AS principal_arn,
            'Group' AS principal_type,
            group_name AS principal_name,
            group_id AS principal_id,
            account_id
        FROM {schema}.groups
        UNION ALL
        SELECT
            arn AS principal_arn,
            'Role' AS principal_type,
            role_name AS principal_name,
            role_id AS principal_id,
            account_id
        FROM {schema}.roles
        """
    )


def create_principal_group_memberships(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Normalize IAM user-to-group memberships for inherited policy expansion."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.principal_group_memberships AS
        SELECT
            user_arn,
            user_name,
            group_arn,
            group_name,
            account_id
        FROM {schema}.user_group_memberships
        """
    )


def create_principal_policy_bindings(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Normalize policy documents that apply directly or through groups."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.principal_policy_bindings AS
        WITH direct_inline AS (
            SELECT
                'inline:' || COALESCE(pi.principal_arn, ip.entity_arn) || ':' ||
                    ip.policy_name AS binding_id,
                COALESCE(pi.principal_arn, ip.entity_arn) AS principal_arn,
                ip.entity_type AS principal_type,
                ip.entity_name AS principal_name,
                ip.entity_id AS principal_id,
                ip.account_id,
                'inline' AS policy_source,
                NULL AS policy_arn,
                ip.policy_name,
                ip.policy_document,
                ip.entity_arn AS source_entity_arn,
                ip.entity_type AS source_entity_type,
                ip.entity_name AS source_entity_name
            FROM {schema}.inline_policies ip
            LEFT JOIN {schema}.principal_index pi
                ON pi.principal_arn = ip.entity_arn
        ),
        direct_managed AS (
            SELECT
                'managed:' || COALESCE(pi.principal_arn, pa.entity_arn) || ':' ||
                    pa.policy_arn AS binding_id,
                COALESCE(pi.principal_arn, pa.entity_arn) AS principal_arn,
                pa.entity_type AS principal_type,
                pa.entity_name AS principal_name,
                pa.entity_id AS principal_id,
                pa.account_id,
                'managed' AS policy_source,
                pa.policy_arn,
                COALESCE(p.policy_name, pa.policy_name) AS policy_name,
                COALESCE(p.policy_document, pa.policy_document) AS policy_document,
                COALESCE(pi.principal_arn, pa.entity_arn) AS source_entity_arn,
                pa.entity_type AS source_entity_type,
                pa.entity_name AS source_entity_name
            FROM {schema}.policy_attachments pa
            LEFT JOIN {schema}.principal_index pi
                ON pi.principal_type = pa.entity_type
                AND (
                    pi.principal_arn = pa.entity_arn
                    OR (pa.entity_arn IS NULL AND pi.principal_id = pa.entity_id)
                    OR (
                        pa.entity_arn IS NULL
                        AND pi.principal_name = pa.entity_name
                        AND pi.account_id = pa.account_id
                    )
                )
            LEFT JOIN {schema}.policies p
                ON p.arn = pa.policy_arn
        ),
        inherited_group_inline AS (
            SELECT
                'inherited_group_inline:' || pgm.user_arn || ':' ||
                    ip.entity_arn || ':' || ip.policy_name AS binding_id,
                pgm.user_arn AS principal_arn,
                'User' AS principal_type,
                pgm.user_name AS principal_name,
                pi.principal_id,
                pgm.account_id,
                'inherited_group_inline' AS policy_source,
                NULL AS policy_arn,
                ip.policy_name,
                ip.policy_document,
                ip.entity_arn AS source_entity_arn,
                'Group' AS source_entity_type,
                ip.entity_name AS source_entity_name
            FROM {schema}.principal_group_memberships pgm
            JOIN {schema}.inline_policies ip
                ON ip.entity_type = 'Group'
                AND ip.entity_arn = pgm.group_arn
            LEFT JOIN {schema}.principal_index pi
                ON pi.principal_arn = pgm.user_arn
        ),
        inherited_group_managed AS (
            SELECT
                'inherited_group_managed:' || pgm.user_arn || ':' ||
                    pgm.group_arn || ':' || pa.policy_arn AS binding_id,
                pgm.user_arn AS principal_arn,
                'User' AS principal_type,
                pgm.user_name AS principal_name,
                pi.principal_id,
                pgm.account_id,
                'inherited_group_managed' AS policy_source,
                pa.policy_arn,
                COALESCE(p.policy_name, pa.policy_name) AS policy_name,
                COALESCE(p.policy_document, pa.policy_document) AS policy_document,
                pgm.group_arn AS source_entity_arn,
                'Group' AS source_entity_type,
                pgm.group_name AS source_entity_name
            FROM {schema}.principal_group_memberships pgm
            JOIN {schema}.policy_attachments pa
                ON pa.entity_type = 'Group'
                AND (
                    pa.entity_arn = pgm.group_arn
                    OR (
                        pa.entity_arn IS NULL
                        AND pa.entity_name = pgm.group_name
                        AND pa.account_id = pgm.account_id
                    )
                )
            LEFT JOIN {schema}.principal_index pi
                ON pi.principal_arn = pgm.user_arn
            LEFT JOIN {schema}.policies p
                ON p.arn = pa.policy_arn
        )
        SELECT * FROM direct_inline
        UNION ALL
        SELECT * FROM direct_managed
        UNION ALL
        SELECT * FROM inherited_group_inline
        UNION ALL
        SELECT * FROM inherited_group_managed
        """
    )


def create_policy_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Explode bound policy documents into one row per IAM statement."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.policy_statements AS
        SELECT
            ppb.binding_id || ':' || CAST(stmt.key AS VARCHAR) AS statement_id,
            ppb.binding_id,
            ppb.principal_arn,
            ppb.principal_type,
            ppb.principal_name,
            ppb.account_id,
            ppb.policy_source,
            ppb.policy_arn,
            ppb.policy_name,
            ppb.source_entity_arn,
            ppb.source_entity_type,
            ppb.source_entity_name,
            CAST(stmt.key AS INTEGER) AS statement_index,
            json_extract_string(stmt.value, '$.Effect') AS effect,
            json_extract(stmt.value, '$.Condition') AS condition,
            stmt.value AS statement_json
        FROM {schema}.principal_policy_bindings ppb,
             json_each(
                 CASE
                     WHEN json_type(ppb.policy_document, '$.Statement') = 'ARRAY'
                         THEN json_extract(ppb.policy_document, '$.Statement')
                     WHEN json_type(ppb.policy_document, '$.Statement') = 'OBJECT'
                         THEN json_array(json_extract(ppb.policy_document, '$.Statement'))
                     ELSE CAST('[]' AS JSON)
                 END
             ) AS stmt
        WHERE ppb.policy_document IS NOT NULL
        """
    )


def create_policy_statement_actions(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Expand Action and NotAction patterns into concrete catalog actions."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.policy_statement_actions AS
        WITH action_patterns AS (
            SELECT
                ps.statement_id,
                json_extract_string(action_value.value, '$') AS action_pattern
            FROM {schema}.policy_statements ps,
                 json_each(
                     CASE
                         WHEN json_type(ps.statement_json, '$.Action') = 'ARRAY'
                             THEN json_extract(ps.statement_json, '$.Action')
                         WHEN json_extract(ps.statement_json, '$.Action') IS NOT NULL
                             THEN json_array(json_extract(ps.statement_json, '$.Action'))
                         ELSE CAST('[]' AS JSON)
                     END
                 ) AS action_value
        ),
        not_action_patterns AS (
            SELECT
                ps.statement_id,
                json_extract_string(not_action_value.value, '$') AS action_pattern
            FROM {schema}.policy_statements ps,
                 json_each(
                     CASE
                         WHEN json_type(ps.statement_json, '$.NotAction') = 'ARRAY'
                             THEN json_extract(ps.statement_json, '$.NotAction')
                         WHEN json_extract(ps.statement_json, '$.NotAction') IS NOT NULL
                             THEN json_array(json_extract(ps.statement_json, '$.NotAction'))
                         ELSE CAST('[]' AS JSON)
                     END
                 ) AS not_action_value
        ),
        not_action_pattern_sets AS (
            SELECT
                statement_id,
                string_agg(action_pattern, ',') AS action_pattern
            FROM not_action_patterns
            GROUP BY statement_id
        ),
        expanded_actions AS (
            SELECT
                ap.statement_id,
                ap.action_pattern,
                ac.action,
                ac.service,
                ac.action_name,
                ac.access_level,
                FALSE AS is_not_action
            FROM action_patterns ap
            JOIN {schema}.action_catalog ac
                ON lower(ac.action) GLOB lower(ap.action_pattern)
        ),
        expanded_not_actions AS (
            SELECT
                naps.statement_id,
                naps.action_pattern,
                ac.action,
                ac.service,
                ac.action_name,
                ac.access_level,
                TRUE AS is_not_action
            FROM not_action_pattern_sets naps
            CROSS JOIN {schema}.action_catalog ac
            WHERE NOT EXISTS (
                SELECT 1
                FROM not_action_patterns nap
                WHERE nap.statement_id = naps.statement_id
                  AND lower(ac.action) GLOB lower(nap.action_pattern)
            )
        )
        SELECT * FROM expanded_actions
        UNION ALL
        SELECT * FROM expanded_not_actions
        """
    )


def create_policy_statement_resources(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Normalize Resource and NotResource patterns from policy statements."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.policy_statement_resources AS
        WITH resource_patterns AS (
            SELECT
                ps.statement_id,
                json_extract_string(resource_value.value, '$') AS resource_pattern,
                NULL AS not_resource_pattern
            FROM {schema}.policy_statements ps,
                 json_each(
                     CASE
                         WHEN json_type(ps.statement_json, '$.Resource') = 'ARRAY'
                             THEN json_extract(ps.statement_json, '$.Resource')
                         WHEN json_extract(ps.statement_json, '$.Resource') IS NOT NULL
                             THEN json_array(json_extract(ps.statement_json, '$.Resource'))
                         ELSE CAST('[]' AS JSON)
                     END
                 ) AS resource_value
        ),
        not_resource_patterns AS (
            SELECT
                ps.statement_id,
                NULL AS resource_pattern,
                json_extract_string(not_resource_value.value, '$') AS not_resource_pattern
            FROM {schema}.policy_statements ps,
                 json_each(
                     CASE
                         WHEN json_type(ps.statement_json, '$.NotResource') = 'ARRAY'
                             THEN json_extract(ps.statement_json, '$.NotResource')
                         WHEN json_extract(ps.statement_json, '$.NotResource') IS NOT NULL
                             THEN json_array(json_extract(ps.statement_json, '$.NotResource'))
                         ELSE CAST('[]' AS JSON)
                     END
                 ) AS not_resource_value
        )
        SELECT * FROM resource_patterns
        UNION ALL
        SELECT * FROM not_resource_patterns
        """
    )


def create_unsupported_policy_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Record policy statements the milestone-one evaluator cannot use safely."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.unsupported_policy_statements AS
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'missing_action_or_not_action' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE json_extract(ps.statement_json, '$.Action') IS NULL
          AND json_extract(ps.statement_json, '$.NotAction') IS NULL
        UNION ALL
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'action_expanded_to_zero_catalog_actions' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE (
              json_extract(ps.statement_json, '$.Action') IS NOT NULL
              OR json_extract(ps.statement_json, '$.NotAction') IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1
              FROM {schema}.policy_statement_actions psa
              WHERE psa.statement_id = ps.statement_id
          )
        UNION ALL
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'missing_resource_or_not_resource' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE NOT EXISTS (
            SELECT 1
            FROM {schema}.policy_statement_resources psr
            WHERE psr.statement_id = ps.statement_id
        )
        UNION ALL
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'unsupported_effect' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE ps.effect NOT IN ('Allow', 'Deny')
           OR ps.effect IS NULL
        UNION ALL
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'has_both_action_and_not_action' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE json_extract(ps.statement_json, '$.Action') IS NOT NULL
          AND json_extract(ps.statement_json, '$.NotAction') IS NOT NULL
        UNION ALL
        SELECT
            ps.statement_id,
            ps.binding_id,
            ps.principal_arn,
            ps.policy_source,
            ps.policy_arn,
            ps.policy_name,
            'has_both_resource_and_not_resource' AS reason,
            ps.statement_json
        FROM {schema}.policy_statements ps
        WHERE json_extract(ps.statement_json, '$.Resource') IS NOT NULL
          AND json_extract(ps.statement_json, '$.NotResource') IS NOT NULL
        """
    )


def create_permission_candidates(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create action/resource matches before explicit deny resolution."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.permission_candidates AS
        WITH supported_statements AS (
            SELECT ps.*
            FROM {schema}.policy_statements ps
            WHERE NOT EXISTS (
                SELECT 1
                FROM {schema}.unsupported_policy_statements ups
                WHERE ups.statement_id = ps.statement_id
            )
        ),
        resource_patterns AS (
            SELECT statement_id, resource_pattern
            FROM {schema}.policy_statement_resources
            WHERE resource_pattern IS NOT NULL
        ),
        statements_with_not_resource AS (
            SELECT DISTINCT statement_id
            FROM {schema}.policy_statement_resources
            WHERE not_resource_pattern IS NOT NULL
        ),
        explicit_resource_matches AS (
            SELECT DISTINCT
                ss.statement_id,
                ss.principal_arn,
                ss.principal_type,
                ss.principal_name,
                ss.account_id,
                ss.effect,
                psa.action_pattern,
                psa.action,
                psa.service AS action_service,
                psa.action_name,
                psa.access_level,
                ri.resource_arn,
                ri.resource_type,
                ri.service AS resource_service,
                ri.account_id AS resource_account_id,
                ri.region AS resource_region,
                ss.condition,
                ss.policy_source,
                ss.policy_arn,
                ss.policy_name,
                ss.source_entity_arn,
                ss.source_entity_type,
                ss.source_entity_name
            FROM supported_statements ss
            JOIN {schema}.policy_statement_actions psa
                ON psa.statement_id = ss.statement_id
            JOIN resource_patterns rp
                ON rp.statement_id = ss.statement_id
            JOIN {schema}.resource_index ri
                ON (
                    rp.resource_pattern = '*'
                    AND ri.service = psa.service
                )
                OR (
                    rp.resource_pattern <> '*'
                    AND ri.resource_arn GLOB rp.resource_pattern
                )
        ),
        not_resource_only_matches AS (
            SELECT DISTINCT
                ss.statement_id,
                ss.principal_arn,
                ss.principal_type,
                ss.principal_name,
                ss.account_id,
                ss.effect,
                psa.action_pattern,
                psa.action,
                psa.service AS action_service,
                psa.action_name,
                psa.access_level,
                ri.resource_arn,
                ri.resource_type,
                ri.service AS resource_service,
                ri.account_id AS resource_account_id,
                ri.region AS resource_region,
                ss.condition,
                ss.policy_source,
                ss.policy_arn,
                ss.policy_name,
                ss.source_entity_arn,
                ss.source_entity_type,
                ss.source_entity_name
            FROM supported_statements ss
            JOIN {schema}.policy_statement_actions psa
                ON psa.statement_id = ss.statement_id
            JOIN statements_with_not_resource nrs
                ON nrs.statement_id = ss.statement_id
            JOIN {schema}.resource_index ri
                ON ri.service = psa.service
            WHERE NOT EXISTS (
                SELECT 1
                FROM resource_patterns rp
                WHERE rp.statement_id = ss.statement_id
            )
        ),
        all_matches AS (
            SELECT * FROM explicit_resource_matches
            UNION ALL
            SELECT * FROM not_resource_only_matches
        )
        SELECT *
        FROM all_matches match
        WHERE NOT EXISTS (
            SELECT 1
            FROM {schema}.policy_statement_resources exclusion
            WHERE exclusion.statement_id = match.statement_id
              AND exclusion.not_resource_pattern IS NOT NULL
              AND match.resource_arn GLOB exclusion.not_resource_pattern
        )
        """
    )


def create_effective_identity_permissions(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Resolve explicit denies and keep surviving allowed identity permissions."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.effective_identity_permissions AS
        SELECT
            allow_row.principal_arn,
            allow_row.principal_type,
            allow_row.principal_name,
            allow_row.account_id AS principal_account_id,
            allow_row.resource_arn,
            allow_row.resource_type,
            allow_row.resource_service,
            allow_row.resource_account_id,
            allow_row.resource_region,
            allow_row.action_pattern,
            allow_row.action,
            allow_row.action_service,
            allow_row.action_name,
            allow_row.access_level,
            allow_row.condition,
            allow_row.policy_source,
            allow_row.policy_arn,
            allow_row.policy_name,
            allow_row.source_entity_arn,
            allow_row.source_entity_type,
            allow_row.source_entity_name,
            CASE
                WHEN allow_row.condition IS NOT NULL THEN 'conditional'
                ELSE 'allowed'
            END AS evaluation_status
        FROM {schema}.permission_candidates allow_row
        WHERE allow_row.effect = 'Allow'
          AND NOT EXISTS (
              SELECT 1
              FROM {schema}.permission_candidates deny_row
              WHERE deny_row.effect = 'Deny'
                AND deny_row.principal_arn = allow_row.principal_arn
                AND deny_row.resource_arn = allow_row.resource_arn
                AND deny_row.action = allow_row.action
          )
        """
    )


def create_resource_access_summary(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Aggregate effective permissions by resource and principal."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resource_access_summary AS
        SELECT
            resource_arn,
            resource_type,
            resource_service,
            resource_account_id,
            resource_region,
            principal_arn,
            principal_type,
            principal_name,
            principal_account_id,
            list_sort(
                list(DISTINCT action_pattern) FILTER (WHERE action_pattern IS NOT NULL)
            ) AS actions,
            list_sort(
                list(DISTINCT action_name) FILTER (WHERE action_name IS NOT NULL)
            ) AS action_names,
            list_sort(
                list(DISTINCT access_level) FILTER (WHERE access_level IS NOT NULL)
            ) AS access_levels,
            list_sort(
                list(DISTINCT COALESCE(policy_arn, policy_source || ':' || policy_name))
            ) AS access_sources,
            list_sort(
                list(DISTINCT policy_source) FILTER (WHERE policy_source IS NOT NULL)
            ) AS policy_sources,
            list_sort(
                list(DISTINCT source_entity_arn) FILTER (WHERE source_entity_arn IS NOT NULL)
            ) AS source_entities,
            bool_or(condition IS NOT NULL) AS has_conditions,
            list_sort(
                list(DISTINCT CAST(condition AS VARCHAR)) FILTER (WHERE condition IS NOT NULL)
            ) AS conditions,
            CASE
                WHEN bool_or(evaluation_status = 'conditional') THEN 'conditional'
                ELSE 'allowed'
            END AS evaluation_status
        FROM {schema}.effective_identity_permissions
        GROUP BY
            resource_arn,
            resource_type,
            resource_service,
            resource_account_id,
            resource_region,
            principal_arn,
            principal_type,
            principal_name,
            principal_account_id
        """
    )


def unested_policies(con, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.unnested_policies AS
        WITH principal_policies AS (
            SELECT
                'inline' AS policy_source,
                entity_type,
                entity_name,
                entity_id,
                policy_name,
                NULL AS policy_arn,
                account_id,
                policy_document
            FROM aws.inline_policies
        
            UNION ALL
        
            SELECT
                'managed' AS policy_source,
                entity_type,
                entity_name,
                entity_id,
                policy_name,
                policy_arn,
                account_id,
                policy_document
            FROM aws.policy_attachments
            WHERE policy_document IS NOT NULL
        ),
        policy_statements AS (
            SELECT
                principal_policies.*,
                CAST(statement.key AS INTEGER) AS statement_index,
                statement.value AS statement_json
            FROM principal_policies,
                 json_each(
                     CASE
                         WHEN json_type(policy_document, '$.Statement') = 'ARRAY'
                             THEN json_extract(policy_document, '$.Statement')
                         ELSE json_array(json_extract(policy_document, '$.Statement'))
                     END
                 ) AS statement
        ),
        statement_actions AS (
            SELECT
                policy_statements.*,
                json_extract_string(action.value, '$') AS action
            FROM policy_statements,
                 json_each(
                     CASE
                         WHEN json_type(statement_json, '$.Action') = 'ARRAY'
                             THEN json_extract(statement_json, '$.Action')
                         ELSE json_array(json_extract(statement_json, '$.Action'))
                     END
                 ) AS action
        ),
        statement_not_actions AS (
            SELECT
                statement_actions.*,
                json_extract_string(not_action.value, '$') AS not_action
            FROM statement_actions,
                 json_each(
                     CASE
                         WHEN json_type(statement_json, '$.NotAction') = 'ARRAY'
                             THEN json_extract(statement_json, '$.NotAction')
                         ELSE json_array(json_extract(statement_json, '$.NotAction'))
                     END
                 ) AS not_action
        ),
        statement_resources AS (
            SELECT
                statement_not_actions.*,
                json_extract_string(resource.value, '$') AS resource
            FROM statement_not_actions,
                 json_each(
                     CASE
                         WHEN json_type(statement_json, '$.Resource') = 'ARRAY'
                             THEN json_extract(statement_json, '$.Resource')
                         ELSE json_array(json_extract(statement_json, '$.Resource'))
                     END
                 ) AS resource
        ),
        statement_not_resources AS (
            SELECT
                statement_resources.*,
                json_extract_string(not_resource.value, '$') AS not_resource
            FROM statement_resources,
                 json_each(
                     CASE
                         WHEN json_type(statement_json, '$.NotResource') = 'ARRAY'
                             THEN json_extract(statement_json, '$.NotResource')
                         ELSE json_array(json_extract(statement_json, '$.NotResource'))
                     END
                 ) AS not_resource
        )
        SELECT
            policy_source,
            entity_type,
            entity_name,
            entity_id,
            policy_name,
            policy_arn,
            statement_index,
            policy_source || ':' || entity_type || ':' || entity_id || ':' ||
                COALESCE(policy_arn, policy_name) || ':' || statement_index AS statement_id,
            account_id,
            statement_json->>'$.Effect' AS effect,
            statement_json->>'$.Condition' AS condition,
            action,
            not_action,
            string_split(action, ':')[1] as action_service,
            string_split(resource, ':')[3] AS resource_service,
            string_split(action, ':')[2] as action_permission,
            resource,
            not_resource,
            statement_json
        FROM statement_not_resources;
""")


def create_resources_with_identities(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create unified table from all AWS resources and IAM identities."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resources_with_identities AS
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service,
            CAST(properties AS VARCHAR) AS properties,
            last_reported_at,
            name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.resources
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            group_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.groups
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            user_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.users
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            role_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.roles
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            policy_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.policies
        """
    )


# (pl.entity_type,)
# (pl.entity_name,)
def has_permissions_old(con: duckdb.DuckDBPyConnection, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.has_permissions AS
        SELECT
            pl.entity_id,
            pl.action_permission,
            pl.resource,
            rr.arn,
            rr.owning_account_id
        FROM aws.resources_with_identities as rr
        JOIN 
            aws.unnested_policies pl 
            ON rr.service GLOB pl.action_service AND rr.arn GLOB pl.resource 
    """)


def has_permissions(con: duckdb.DuckDBPyConnection, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.has_permissions AS
        SELECT
            pl.statement_id,
            pl.policy_source,
            pl.entity_type,
            pl.entity_name,
            pl.entity_id,
            pl.effect,
            pl.condition,
            pl.action,
            pl.not_action,
            pl.action_permission,
            pl.resource,
            pl.not_resource,
            rr.arn,
            rr.owning_account_id
        FROM aws.resources_with_identities as rr
        JOIN 
            aws.unnested_policies pl 
            ON rr.service GLOB pl.action_service
            AND (
                rr.arn GLOB pl.resource
                OR (pl.resource IS NULL AND pl.not_resource IS NOT NULL)
            )
        WHERE NOT EXISTS (
            SELECT 1
            FROM aws.unnested_policies nr
            WHERE nr.statement_id = pl.statement_id
              AND nr.not_resource IS NOT NULL
              AND rr.arn GLOB nr.not_resource
        )
    """)


def effective_permissions(con: duckdb.DuckDBPyConnection, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.effective_permissions AS
        WITH allow_permissions AS (
            SELECT *
            FROM {schema}.has_permissions
            WHERE effect = 'Allow'
        ),
        deny_permissions AS (
            SELECT *
            FROM {schema}.has_permissions
            WHERE effect = 'Deny'
        ),
        surviving_allow_permissions AS (
            SELECT allow_row.*
            FROM allow_permissions allow_row
            WHERE NOT EXISTS (
                SELECT 1
                FROM deny_permissions deny_row
                WHERE deny_row.entity_id = allow_row.entity_id
                  AND deny_row.arn = allow_row.arn
                  AND (
                      deny_row.action = allow_row.action
                      OR deny_row.action = '*'
                      OR lower(allow_row.action) GLOB lower(deny_row.action)
                  )
            )
        )
        SELECT
            entity_id,
            arn,
            owning_account_id,
            list_sort(
                list(DISTINCT action) FILTER (WHERE action IS NOT NULL)
            ) AS allowed_actions,
            list_sort(
                list(DISTINCT action_permission) FILTER (
                    WHERE action_permission IS NOT NULL
                )
            ) AS allowed_action_permissions,
            list_sort(
                list(DISTINCT not_action) FILTER (WHERE not_action IS NOT NULL)
            ) AS not_actions,
        FROM surviving_allow_permissions
        GROUP BY
            entity_id,
            arn,
            owning_account_id
    """)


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
            r.role_id,
            r.account_id,
            CAST(stmt.key AS INTEGER) AS statement_index,
            json_extract_string(stmt.value, '$.Effect') AS effect,
            json_extract_string(stmt.value, '$.Action') AS action,
            json_extract(stmt.value, '$.Condition') AS condition,
            json_extract(stmt.value, '$.Principal') AS principal
        FROM {schema}.roles r,
             json_each(r.assume_role_policy_document, '$.Statement') AS stmt
        """
    )


def create_used_policies(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Extract distinct used policies from policy attachments."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.used_policies AS
        SELECT DISTINCT policy_arn
        FROM {schema}.policy_attachments
        """
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Apply all AWS preprocessing transformations to DuckDB."""
    create_action_catalog(con, schema)
    create_resource_index(con, schema)
    create_principal_index(con, schema)

    # create_principal_group_memberships(con, schema)

    create_principal_policy_bindings(con, schema)
    create_policy_statements(con, schema)
    create_policy_statement_actions(con, schema)
    create_policy_statement_resources(con, schema)
    create_unsupported_policy_statements(con, schema)
    create_permission_candidates(con, schema)
    create_effective_identity_permissions(con, schema)
    create_resource_access_summary(con, schema)
    create_resources_with_identities(con, schema)
    create_role_trust_statements(con, schema)
    create_used_policies(con, schema)
    unested_policies(con, schema)
    has_permissions(con, schema)
    effective_permissions(con, schema)
    # distinct_permissions(con, schema)
