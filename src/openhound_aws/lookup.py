from functools import lru_cache

import duckdb
from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager, logger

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
    def ebs_root_instance_arns(self) -> frozenset[str]:
        rows = self._find_all_objects(
            f"""SELECT instances.arn
            FROM {self.schema}.ec2_instances instances
            WHERE EXISTS (
                SELECT 1
                FROM json_each(
                    coalesce(
                        json_extract(instances.instance, '$.BlockDeviceMappings'),
                        '[]'::JSON
                    )
                ) mappings
                WHERE json_extract_string(mappings.value, '$.DeviceName') =
                      json_extract_string(instances.instance, '$.RootDeviceName')
                  AND json_type(mappings.value, '$.Ebs') = 'OBJECT'
            )
            ORDER BY instances.arn;
            """
        )
        return frozenset(row[0] for row in rows)

    @lru_cache
    def ssm_managed_instance_arns(self) -> frozenset[str]:
        rows = self._find_all_objects(
            f"""SELECT concat(
                'arn:aws:ec2:',
                region,
                ':',
                account_id,
                ':instance/',
                coalesce(
                    json_extract_string(instance_information, '$.InstanceId'),
                    json_extract_string(instance_information, '$.instance_id')
                )
            ) AS instance_arn
            FROM {self.schema}.ssm_managed_instances
            WHERE starts_with(
                coalesce(
                    json_extract_string(instance_information, '$.InstanceId'),
                    json_extract_string(instance_information, '$.instance_id')
                ),
                'i-'
            )
            ORDER BY instance_arn;
            """
        )
        return frozenset(row[0] for row in rows)

    @lru_cache
    def role_trusted_services(self, role_arn: str) -> list[str]:
        rows = self._find_all_objects(
            f"""SELECT DISTINCT
                json_extract_string(service.value, '$') AS service_principal
            FROM {self.schema}.role_trust_statements trusts
            CROSS JOIN json_each(
                CASE
                    WHEN json_type(trusts.principal, '$.Service') = 'ARRAY'
                        THEN json_extract(trusts.principal, '$.Service')
                    WHEN json_type(trusts.principal, '$.Service') = 'VARCHAR'
                        THEN json_array(json_extract(trusts.principal, '$.Service'))
                    ELSE '[]'::JSON
                END
            ) service
            WHERE trusts.arn = ?
              AND trusts.effect = 'Allow'
            ORDER BY service_principal;
            """,
            [role_arn],
        )
        return [row[0] for row in rows]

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
        rows = self._find_all_objects(
            f"""SELECT
                principal_arn
            FROM {self.schema}.principal_managed_policy_attachments
            WHERE policy_arn = ?
            ORDER BY principal_arn;
            """,
            [policy_arn],
        )
        return frozenset(row[0] for row in rows)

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

    @lru_cache
    def principal_permissions(self, arn: str) -> list[tuple]:
        return self._find_all_objects(
            f"""SELECT
                resource_type,
                resource_arn,
                action,
                conditions
            FROM {self.schema}.principal_permission_edges
            WHERE principal_arn = ?""",
            [arn],
        )

    @lru_cache
    def ssm_parameter_encryption(
        self, parameter_arn: str
    ) -> tuple[str | None, str | None, str | None, str | None] | None:
        return self._find_single_row(
            f"""SELECT
                parameter_type,
                key_id,
                key_arn,
                key_manager
            FROM {self.schema}.ssm_parameter_encryption
            WHERE parameter_arn = ?;
            """,
            [parameter_arn],
        )

    @lru_cache
    def pretrust_assume_roles(self, principal_arn: str) -> list[tuple[str, str]]:
        return self._find_all_objects(
            f"""SELECT
                role_arn,
                conditions
            FROM {self.schema}.pretrust_assume_role_edges
            WHERE principal_arn = ?
            ORDER BY role_arn;""",
            [principal_arn],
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
