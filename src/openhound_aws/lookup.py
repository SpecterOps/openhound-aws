from functools import lru_cache

import duckdb
from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager, logger

from openhound_aws.permissions import (
    ConstraintPolicyStatementRow,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)


class AWSLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "aws"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client

    def _find_single_row(self, *args) -> tuple | None:
        try:
            self.client.execute(*args)
            result = self.client.fetchone()
            return result if result else None

        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
            return None

        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
            return None

    @lru_cache
    def account_organization(
        self, account_id: str
    ) -> tuple[str | None, str | None, str | None] | None:
        row = self._find_single_row(
            f"""SELECT
                org_id,
                org_path,
                management_account_id
            FROM {self.schema}.account_organization_context
            WHERE account_id = ?;
            """,
            [account_id],
        )
        return row

    @lru_cache(maxsize=None)
    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[
        str | None,
        str | None,
        str | None,
        str | None,
        str,
        bool,
    ] | None:
        return self._find_single_row(
            f"""SELECT
                account_id,
                principal_type,
                username,
                userid,
                coalesce(
                    json_extract(to_json(context), '$.tags'),
                    json('[]')
                )::VARCHAR,
                coalesce(
                    try_cast(
                        json_extract_string(
                            to_json(context),
                            '$.principal_tags_known'
                        ) AS BOOLEAN
                    ),
                    FALSE
                )
            FROM {self.schema}.principal_condition_context context
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    @lru_cache
    def iam_principals(self) -> tuple[tuple[str, str, str], ...]:
        rows = self._find_all_objects(
            f"""SELECT
                principal_arn,
                account_id,
                principal_type
            FROM {self.schema}.principal_condition_context
            ORDER BY principal_arn;
            """
        )
        return tuple(rows)

    @lru_cache
    def is_ssm_managed_instance(
        self,
        account_id: str,
        region: str,
        instance_id: str,
    ) -> bool:
        row = self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.ssm_managed_instances
                WHERE account_id = ?
                  AND region = ?
                  AND json_extract_string(
                      instance_information,
                      '$.InstanceId'
                  ) = ?
            );
            """,
            [account_id, region, instance_id],
        )
        return bool(row and row[0])

    @lru_cache
    def s3_bucket_authorization_context(
        self,
        bucket_arn: str,
        account_id: str,
    ) -> tuple[str | None, bool, bool, bool, bool] | None:
        return self._find_single_row(
            f"""WITH account_settings AS (
                SELECT
                    bool_or(coalesce(try_cast(json_extract_string(
                        to_json(blocks),
                        '$.public_access_block_configuration.BlockPublicAcls'
                    ) AS BOOLEAN), FALSE)) AS block_public_acls,
                    bool_or(coalesce(try_cast(json_extract_string(
                        to_json(blocks),
                        '$.public_access_block_configuration.IgnorePublicAcls'
                    ) AS BOOLEAN), FALSE)) AS ignore_public_acls,
                    bool_or(coalesce(try_cast(json_extract_string(
                        to_json(blocks),
                        '$.public_access_block_configuration.BlockPublicPolicy'
                    ) AS BOOLEAN), FALSE)) AS block_public_policy,
                    bool_or(coalesce(try_cast(json_extract_string(
                        to_json(blocks),
                        '$.public_access_block_configuration.RestrictPublicBuckets'
                    ) AS BOOLEAN), FALSE)) AS restrict_public_buckets
                FROM {self.schema}.s3_account_public_access_blocks blocks
                WHERE json_extract_string(to_json(blocks), '$.account_id') = ?
            ), bucket_settings AS (
                SELECT
                    json_extract_string(
                        to_json(buckets),
                        '$.ownership_controls.Rules[0].ObjectOwnership'
                    ) AS object_ownership,
                    coalesce(try_cast(json_extract_string(
                        to_json(buckets),
                        '$.public_access_block_configuration.BlockPublicAcls'
                    ) AS BOOLEAN), FALSE) AS block_public_acls,
                    coalesce(try_cast(json_extract_string(
                        to_json(buckets),
                        '$.public_access_block_configuration.IgnorePublicAcls'
                    ) AS BOOLEAN), FALSE) AS ignore_public_acls,
                    coalesce(try_cast(json_extract_string(
                        to_json(buckets),
                        '$.public_access_block_configuration.BlockPublicPolicy'
                    ) AS BOOLEAN), FALSE) AS block_public_policy,
                    coalesce(try_cast(json_extract_string(
                        to_json(buckets),
                        '$.public_access_block_configuration.RestrictPublicBuckets'
                    ) AS BOOLEAN), FALSE) AS restrict_public_buckets
                FROM {self.schema}.s3_buckets buckets
                WHERE json_extract_string(to_json(buckets), '$.arn') = ?
            )
            SELECT
                buckets.object_ownership,
                buckets.block_public_acls
                    OR coalesce(accounts.block_public_acls, FALSE),
                buckets.ignore_public_acls
                    OR coalesce(accounts.ignore_public_acls, FALSE),
                buckets.block_public_policy
                    OR coalesce(accounts.block_public_policy, FALSE),
                buckets.restrict_public_buckets
                    OR coalesce(accounts.restrict_public_buckets, FALSE)
            FROM bucket_settings buckets
            CROSS JOIN account_settings accounts;
            """,
            [account_id, bucket_arn],
        )

    @lru_cache
    def external_role_trust_accounts(self, account_id: str) -> list[str]:
        rows = self._find_all_objects(
            f"""SELECT
                trusted_account_id
            FROM {self.schema}.external_role_trust_accounts
            WHERE source_account_id = ?
            ORDER BY trusted_account_id;
            """,
            [account_id],
        )
        return [row[0] for row in rows]

    @lru_cache
    def organization_policy_accounts(
        self, policy_eval_type: str, policy_id: str
    ) -> list[str]:
        rows = self._find_all_objects(
            f"""SELECT
                target_account_id
            FROM {self.schema}.organization_policy_account_edges
            WHERE policy_eval_type = ?
              AND policy_id = ?
            ORDER BY target_account_id;
            """,
            [policy_eval_type, policy_id],
        )
        return [row[0] for row in rows]

    @lru_cache
    def instance_profile_role(
        self, account_id: str, instance_profile_arn: str
    ) -> str | None:
        return self._find_single_object(
            f"""SELECT
                role_arn
            FROM {self.schema}.instance_profile_roles
            WHERE account_id = ?
              AND instance_profile_arn = ?;
            """,
            [account_id, instance_profile_arn],
        )

    @lru_cache
    def eks_irsa_roles(self, cluster_arn: str) -> list[tuple[str, str]]:
        return self._find_all_objects(
            f"""SELECT
                role_arn,
                conditions
            FROM {self.schema}.eks_irsa_role_edges
            WHERE cluster_arn = ?
            ORDER BY role_arn;
            """,
            [cluster_arn],
        )

    @lru_cache
    def collection_environment_account(self) -> str | None:
        account_id = self._find_single_object(
            f"""SELECT account_id
            FROM {self.schema}.organizations
            LIMIT 1;
            """
        )
        if account_id:
            return account_id

        return self._find_single_object(
            f"""SELECT min(account_id)
            FROM {self.schema}.accounts;
            """
        )

    @lru_cache
    def account_exists(self, account_id: str) -> bool:
        row = self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.accounts
                WHERE account_id = ?
            );""",
            [account_id],
        )
        return bool(row and row[0])

    @lru_cache(maxsize=None)
    def permission_boundary(self, principal_arn: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
                boundary_policy_arn
            FROM {self.schema}.permission_boundaries
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    @lru_cache
    def managed_policy_principals(self, policy_arn: str) -> frozenset[str]:
        return frozenset(
            row[0]
            for row in self._find_all_objects(
                f"""SELECT DISTINCT entity_arn
                FROM {self.schema}.policy_attachments
                WHERE policy_arn = ?
                  AND entity_type IN ('User', 'Role')
                ORDER BY entity_arn""",
                [policy_arn],
            )
        )

    @lru_cache
    def group(self, account_id: str | None, group_name: str) -> str | None:
        return self._find_single_object(
            f"""SELECT DISTINCT
                arn
            FROM {self.schema}.groups
            WHERE account_id = ?
              AND group_name = ?;
            """,
            [account_id, group_name],
        )

    @lru_cache
    def user(self, user_name: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
                arn
            FROM {self.schema}.users
            WHERE user_name = ?;
            """,
            [user_name],
        )

    @lru_cache
    def role(self, role_name: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
                arn
            FROM {self.schema}.roles
            WHERE role_name = ?;
            """,
            [role_name],
        )

    @lru_cache
    def used_policy(self, policy_arn: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
            policy_arn
            FROM {self.schema}.used_policies
            WHERE policy_arn = ?
            """,
            [policy_arn],
        )

    def _permission_rows(
        self, where_clause: str, parameters: list[str]
    ) -> tuple[ProvisionalPermission, ...]:
        rows = self._find_all_objects(
            f"""SELECT
                principal_arn,
                principal_account_id,
                action,
                resource_arn,
                resource_account_id,
                resource_type,
                resource_has_policy,
                resource_has_conditions,
                conditions
            FROM {self.schema}.principal_permission_edges
            WHERE {where_clause}
            ORDER BY principal_arn, resource_arn, action""",
            parameters,
        )
        return tuple(ProvisionalPermission(*row) for row in rows)

    @lru_cache
    def principal_permissions(
        self, principal_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return self._permission_rows("principal_arn = ?", [principal_arn])

    @lru_cache
    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return self._permission_rows("resource_arn = ?", [resource_arn])

    @lru_cache
    def permissions_for_account(
        self, account_id: str
    ) -> tuple[ProvisionalPermission, ...]:
        return self._permission_rows(
            "resource_account_id = ? AND resource_type = 'aws:account'",
            [account_id],
        )

    @lru_cache
    def kms_key(
        self,
        key_id: str,
        account_id: str,
        region: str,
    ) -> tuple[str, str | None] | None:
        return self._find_single_row(
            f"""SELECT
                json_extract_string(key_metadata, '$.Arn'),
                json_extract_string(key_metadata, '$.KeyManager')
            FROM {self.schema}.kms_keys keys
            WHERE account_id = ?
              AND region = ?
              AND (
                  json_extract_string(key_metadata, '$.Arn') = ?
                  OR json_extract_string(key_metadata, '$.KeyId') = ?
                  OR EXISTS (
                      SELECT 1
                      FROM json_each(keys.aliases) aliases
                      WHERE json_extract_string(aliases.value, '$.AliasName') = ?
                         OR json_extract_string(aliases.value, '$.AliasArn') = ?
                  )
              )
            LIMIT 1;""",
            [account_id, region, key_id, key_id, key_id, key_id],
        )

    @lru_cache
    def resource_policy_statements(
        self, resource_arn: str
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        rows = self._find_all_objects(
            f"""SELECT
                statement_id,
                policy_eval_type,
                policy_resource_arn,
                resource_type,
                resource_account_id,
                statement_json::VARCHAR,
                effect,
                principal_json::VARCHAR,
                condition::VARCHAR,
                has_action,
                has_not_action,
                has_resource,
                has_not_resource
            FROM {self.schema}.resource_policy_statements
            WHERE policy_resource_arn = ?
               OR starts_with(?, policy_resource_arn || '/')
            ORDER BY length(policy_resource_arn) DESC, statement_id""",
            [resource_arn, resource_arn],
        )
        return tuple(ResourcePolicyStatementRow(*row) for row in rows)

    @lru_cache(maxsize=None)
    def principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        rows = self._find_all_objects(
            f"""SELECT
                statement_id,
                policy_eval_type,
                policy_identifier AS evaluation_scope,
                policy_identifier,
                statement_json::VARCHAR,
                condition::VARCHAR
            FROM {self.schema}.policy_statements
            WHERE principal_arn = ?
            UNION ALL
            SELECT
                statement_id,
                policy_eval_type,
                policy_identifier AS evaluation_scope,
                policy_identifier,
                statement_json::VARCHAR,
                condition::VARCHAR
            FROM {self.schema}.permission_boundary_statements
            WHERE principal_arn = ?
            ORDER BY policy_eval_type, evaluation_scope, statement_id""",
            [principal_arn, principal_arn],
        )
        return tuple(ConstraintPolicyStatementRow(*row) for row in rows)

    @lru_cache
    def organization_constraint_statements(
        self,
        policy_eval_type: str,
        account_id: str,
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        rows = self._find_all_objects(
            f"""SELECT
                statement_id,
                policy_eval_type,
                attachment_target_id AS evaluation_scope,
                policy_id AS policy_identifier,
                statement_json::VARCHAR,
                condition::VARCHAR
            FROM {self.schema}.organization_policy_statements
            WHERE policy_eval_type = ?
              AND target_account_id = ?
            ORDER BY evaluation_scope, policy_identifier, statement_id""",
            [policy_eval_type, account_id],
        )
        return tuple(ConstraintPolicyStatementRow(*row) for row in rows)

    @lru_cache
    def organization_policy_scopes(
        self,
        policy_eval_type: str,
        account_id: str,
    ) -> tuple[str, ...]:
        rows = self._find_all_objects(
            f"""SELECT DISTINCT
                attachment_target_id
            FROM {self.schema}.effective_organization_policy_accounts
            WHERE policy_eval_type = ?
              AND target_account_id = ?
              AND policy_document IS NOT NULL
            ORDER BY attachment_target_id""",
            [policy_eval_type, account_id],
        )
        return tuple(row[0] for row in rows)

    @lru_cache
    def get_resource_type(self, arn: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
                resource_type
            FROM {self.schema}.resources_with_identities
            WHERE arn = ?;""",
            [arn],
        )
