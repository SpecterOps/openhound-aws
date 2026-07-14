from functools import lru_cache

import duckdb
from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager, logger


class AWSLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "aws"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client

    def _find_single_row(self, *args) -> tuple[str] | None:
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
    def account_organization(self, account_id: str) -> tuple[str] | None:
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

    @lru_cache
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
    def role_trusts(self, role_arn: str) -> list:
        return self._find_all_objects(
            f"""SELECT
            arn,
            role_name,
            condition,
            principal
            FROM {self.schema}.role_trust_statements
            WHERE arn = ? and effect = 'Allow' and action = 'sts:AssumeRole'
            """,
            [role_arn],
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

    @lru_cache
    def allowed_resources(self, target: str) -> list[tuple]:
        return self._find_all_objects(
            f"""SELECT
                arn,
                region,
                resource_type,
                owning_account_id
            FROM {self.schema}.resources_with_identities
            WHERE arn GLOB ?;""",
            [target],
        )

    @lru_cache
    def principal_permissions(self, arn: str) -> list[tuple]:
        return self._find_all_objects(
            f"""SELECT
                permissions.resource_type,
                permissions.resource_arn,
                permissions.action,
                coalesce(metadata.conditions, '') AS conditions
            FROM {self.schema}.final_permission_triples permissions
            LEFT JOIN {self.schema}.final_permission_condition_metadata metadata
              ON metadata.principal_arn = permissions.principal_arn
             AND metadata.action = permissions.action
             AND metadata.resource_arn = permissions.resource_arn
            WHERE permissions.principal_arn = ?""",
            [arn],
        )

    @lru_cache
    def get_resource_type(self, arn: str) -> str | None:
        return self._find_single_object(
            f"""SELECT
                resource_type
            FROM {self.schema}.resources_with_identities
            WHERE arn = ?;""",
            [arn],
        )
