from collections.abc import Collection, Iterator
from functools import lru_cache

import duckdb
from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager, logger

from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
from openhound_aws.permissions.conversion_evaluation import (
    AccountIdentityPermissionRows,
    ConversionIdentityEvaluator,
)
from openhound_aws.permissions.definitions import PermissionEvaluationOwner
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.native_evaluation import (
    evaluate_native_account_batches,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.route_bitmaps import (
    ROUTE_BITMAP_CODEC,
    ROUTE_BITMAP_VERSION,
)
from openhound_aws.permissions.types import (
    ConstraintPolicyStatementRow,
    PrincipalConstraintInput,
    S3ConversionPartition,
)

_EVALUATION_OWNER_BY_ACTION = {
    definition.action: definition.evaluation_owner
    for definition in PERMISSION_DEFINITIONS
}


class AWSLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "aws"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client
        self._principal_constraint_inputs: dict[str, PrincipalConstraintInput] = {}
        self._principal_constraint_inputs_available: bool | None = None
        self._native_conversion_batches_available: bool | None = None
        self._conversion_identity_routes_available: bool | None = None
        self._identity_route_outcomes_available: bool | None = None
        self._conversion_identity_evaluator: ConversionIdentityEvaluator | None = None
        self._identity_evaluation_programs: tuple[dict, ...] = ()
        self._identity_broad_principal_actions: tuple[dict, ...] = ()
        self._compact_permission_lookup_available: bool | None = None
        self._permission_lookup_principals: tuple[tuple, ...] = ()
        self._permission_lookup_actions: tuple[tuple, ...] = ()

    def _find_single_row(self, *args) -> tuple | None:
        """Execute a lookup and return one row while logging DuckDB failures."""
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
        """Return organization condition context for one collected account."""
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

    # Wildcard resource policies revisit every principal for multiple actions.
    # Cache this small, finite principal inventory to avoid LRU thrashing.
    @lru_cache(maxsize=None)
    def principal_condition_values(
            self, principal_arn: str
    ) -> (
            tuple[
                str | None,
                str | None,
                str | None,
                str | None,
                str,
                bool,
                str | None,
                str | None,
            ]
            | None
    ):
        """Return the statically known policy-condition values for a principal."""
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
                ),
                org_id,
                org_path
            FROM {self.schema}.principal_condition_context context
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    @lru_cache(maxsize=None)
    def principal_resource_tags(self, principal_arn: str) -> str | None:
        """Return collected IAM tags when the principal is the target resource."""
        return self._find_single_object(
            f"""SELECT
                coalesce(
                    json_extract(to_json(context), '$.tags'),
                    json('[]')
                )::VARCHAR
            FROM {self.schema}.principal_condition_context context
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    @lru_cache(maxsize=None)
    def resource_condition_tags(self, resource_arn: str) -> str | None:
        """Return known tags for a collected condition-evaluation resource."""
        return self._find_single_object(
            f"""SELECT tags::VARCHAR
            FROM {self.schema}.resource_condition_context
            WHERE resource_arn = ?
              AND resource_tags_known;""",
            [resource_arn],
        )

    @lru_cache
    def iam_principals(self) -> list[tuple[str, str, str]]:
        """Return the finite IAM principal inventory used for policy expansion."""
        return self._find_all_objects(
            f"""SELECT
                principal_arn,
                account_id,
                principal_type
            FROM {self.schema}.principal_condition_context
            ORDER BY principal_arn;
            """
        )

    def iam_principals_for_account(
            self,
            account_id: str,
    ) -> tuple[tuple[str, str, str], ...]:
        """Return only the IAM inventory reachable by one account's policies."""
        return tuple(
            self._find_all_objects(
                f"""SELECT
                    principal_arn,
                    account_id,
                    principal_type
                FROM {self.schema}.principal_condition_context
                WHERE account_id = ?
                ORDER BY principal_arn""",
                [account_id],
            )
        )

    def preload_s3_principal_constraint_inputs(
            self,
            target_account_id: str,
    ) -> None:
        """Cache all principal programs used by one account's S3 partitions."""
        rows = self._find_all_objects(
            f"""SELECT
                principal_arn,
                has_context,
                account_id,
                principal_type,
                username,
                userid,
                tags,
                principal_tags_known,
                org_id,
                org_path,
                has_boundary,
                statements
            FROM {self.schema}.conversion_s3_principal_inputs
            WHERE target_account_id = ?""",
            [target_account_id],
        )
        for row in rows:
            condition_values = (
                tuple(row[2:10]) if row[1] else None
            )
            statements = tuple(
                ConstraintPolicyStatementRow(
                    statement_id=statement["statement_id"],
                    evaluation_type=statement["evaluation_type"],
                    evaluation_scope=statement["evaluation_scope"],
                    policy_identifier=statement["policy_identifier"],
                    statement_json=statement["statement_json"],
                    condition=statement["condition"],
                    policy_version=statement["policy_version"],
                )
                for statement in row[11] or ()
            )
            self._principal_constraint_inputs[row[0]] = PrincipalConstraintInput(
                principal_arn=row[0],
                condition_values=condition_values,
                has_boundary=row[10],
                statements=statements,
            )

    @lru_cache(maxsize=None)
    def iam_principal_exists(self, principal_arn: str) -> tuple[bool] | None:
        """Return whether an explicit IAM principal endpoint was collected."""
        return self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.principal_condition_context
                WHERE principal_arn = ?
            );""",
            [principal_arn],
        )

    @lru_cache
    def is_ssm_managed_instance(
            self,
            account_id: str,
            region: str,
            instance_id: str,
    ) -> tuple[bool] | None:
        """Return whether SSM reports the EC2 instance as managed."""
        return self._find_single_row(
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

    @lru_cache(maxsize=256)
    def s3_bucket_authorization_context(
            self,
            bucket_arn: str,
            account_id: str,
    ) -> tuple[str | None, bool, bool, str, bool] | None:
        """Return effective ownership and public-access controls for a bucket."""
        return self._find_single_row(
            f"""SELECT
                object_ownership,
                ignore_public_acls,
                restrict_public_buckets,
                coalesce(
                    json_extract(to_json(context), '$.resource_tags'),
                    json('[]')
                )::VARCHAR,
                coalesce(
                    try_cast(
                        json_extract_string(
                            to_json(context),
                            '$.resource_tags_known'
                        ) AS BOOLEAN
                    ),
                    FALSE
                )
            FROM {self.schema}.s3_bucket_authorization_context context
            WHERE bucket_arn = ?
              AND account_id = ?;
            """,
            [bucket_arn, account_id],
        )

    def s3_object_permission_requests(
            self,
            bucket_arn: str,
    ) -> list[tuple[str, str, str]]:
        """Return compact identity requests for a bucket's collected objects."""
        return self._find_all_objects(
            f"""SELECT
                principal_arn,
                principal_account_id,
                action
            FROM {self.schema}.s3_object_permission_requests
            WHERE bucket_arn = ?
            ORDER BY principal_arn, action""",
            [bucket_arn],
        )

    def s3_object_arns(self, bucket_arn: str) -> tuple[str, ...]:
        """Return the bounded object inventory owned by one collected bucket."""
        return tuple(
            row[0]
            for row in self._find_all_objects(
                f"""SELECT object_arn
                FROM {self.schema}.s3_object_inventory
                WHERE bucket_arn = ?
                ORDER BY object_arn""",
                [bucket_arn],
            )
        )

    def iter_s3_conversion_partitions_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 64,
    ) -> Iterator[S3ConversionPartition]:
        """Stream pre-grouped S3 inputs through one simple account scan."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    account_id,
                    bucket_arn,
                    partition_id,
                    object_ownership,
                    ignore_public_acls,
                    restrict_public_buckets,
                    resource_tags,
                    resource_tags_known,
                    policy_is_public,
                    candidates,
                    statements,
                    object_requests,
                    object_arns
                FROM {self.schema}.conversion_s3_partitions
                WHERE account_id = ?
                ORDER BY bucket_arn, partition_id""",
                [account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from (
                    S3ConversionPartition.from_lookup_row(row) for row in rows
                )
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    @lru_cache
    def external_role_trust_accounts(self, account_id: str) -> list[tuple[str]]:
        """Return collected external accounts structurally trusted by this account."""
        return self._find_all_objects(
            f"""SELECT
                trusted_account_id
            FROM {self.schema}.external_role_trust_accounts
            WHERE source_account_id = ?
            ORDER BY trusted_account_id;
            """,
            [account_id],
        )

    @lru_cache(maxsize=2)
    def role_trusted_services(
            self,
            account_id: str,
    ) -> list[tuple[str, str]]:
        """Return raw role/service trust pairs for one collected account."""
        return self._find_all_objects(
            f"""SELECT
                role_arn,
                trusted_service
            FROM {self.schema}.role_trusted_services
            WHERE account_id = ?
            ORDER BY role_arn, trusted_service;
            """,
            [account_id],
        )

    @lru_cache
    def organization_policy_accounts(
            self, policy_eval_type: str, policy_id: str
    ) -> list[tuple[str]]:
        """Return accounts structurally covered by one SCP or RCP."""
        return self._find_all_objects(
            f"""SELECT
                target_account_id
            FROM {self.schema}.organization_policy_account_edges
            WHERE policy_eval_type = ?
              AND policy_id = ?
            ORDER BY target_account_id;
            """,
            [policy_eval_type, policy_id],
        )

    @lru_cache
    def instance_profile_role(
            self, account_id: str, instance_profile_arn: str
    ) -> str | None:
        """Resolve an instance profile to its attached role within one account."""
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
        """Return structurally matched IRSA roles and trust conditions for a cluster."""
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
        """Choose the account used to own collection-environment policy nodes."""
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
    def account_exists(self, account_id: str) -> tuple[bool] | None:
        """Return whether the account is present in the collected account inventory."""
        return self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.accounts
                WHERE account_id = ?
            );""",
            [account_id],
        )

    @lru_cache(maxsize=None)
    def permission_boundary(self, principal_arn: str) -> str | None:
        """Return the managed-policy ARN attached as a principal boundary."""
        return self._find_single_object(
            f"""SELECT
                boundary_policy_arn
            FROM {self.schema}.permission_boundaries
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    @lru_cache(maxsize=2)
    def principal_policy_relationships(
            self,
            account_id: str,
    ) -> list[tuple[str, str, str]]:
        """Return raw policy attachments and boundaries for one account."""
        return self._find_all_objects(
            f"""SELECT
                'attachment' AS relationship_type,
                policy_arn,
                entity_arn AS principal_arn
            FROM {self.schema}.policy_attachments
            WHERE account_id = ?
              AND entity_type IN ('User', 'Role')
            UNION ALL
            SELECT
                'boundary',
                boundary_policy_arn,
                principal_arn
            FROM {self.schema}.permission_boundaries
            WHERE split_part(principal_arn, ':', 5) = ?""",
            [account_id, account_id],
        )

    @lru_cache
    def managed_policy_principals(self, policy_arn: str) -> list[tuple[str]]:
        """Return users and roles directly attached to a managed policy."""
        return self._find_all_objects(
            f"""SELECT DISTINCT entity_arn
            FROM {self.schema}.policy_attachments
            WHERE policy_arn = ?
              AND entity_type IN ('User', 'Role')
            ORDER BY entity_arn""",
            [policy_arn],
        )

    @lru_cache
    def group(self, account_id: str | None, group_name: str) -> str | None:
        """Resolve an IAM group name to its ARN within one account."""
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
    def used_policy(self, policy_arn: str) -> str | None:
        """Return the policy ARN only when an attachment or boundary uses it."""
        return self._find_single_object(
            f"""SELECT
            policy_arn
            FROM {self.schema}.used_policies
            WHERE policy_arn = ?
            """,
            [policy_arn],
        )

    def _permission_rows(
            self,
            where_clause: str,
            parameters: list[object],
            table_name: str = "principal_permission_edges",
    ) -> list[tuple]:
        """Return normalized permission query rows without modifying them."""
        return self._find_all_objects(
            f"""SELECT
                principal_arn,
                principal_account_id,
                action,
                resource_arn,
                resource_account_id,
                resource_type,
                resource_has_policy,
                conditions
            FROM {self.schema}.{table_name}
            WHERE {where_clause}""",
            parameters,
        )

    def _has_compact_permission_lookup(self) -> bool:
        """Return whether every compact permission lookup table is available."""
        if self._compact_permission_lookup_available is None:
            required_tables = [
                "permission_lookup_actions",
                "permission_lookup_facts",
                "permission_lookup_metadata",
                "permission_lookup_principals",
                "permission_lookup_resources",
                "permission_resource_bundles",
            ]
            row = self._find_single_row(
                """SELECT count(DISTINCT table_name)
                FROM information_schema.tables
                WHERE table_schema = ?
                  AND table_name IN ?""",
                [self.schema, required_tables],
            )
            self._compact_permission_lookup_available = bool(
                row and row[0] == len(required_tables)
            )
            if self._compact_permission_lookup_available:
                completion = self._find_single_row(
                    f"""SELECT coalesce(bool_or(is_complete), FALSE)
                    FROM {self.schema}.permission_lookup_metadata"""
                )
                self._compact_permission_lookup_available = bool(
                    completion and completion[0]
                )
        return self._compact_permission_lookup_available

    def _has_conversion_identity_routes(self) -> bool:
        """Return whether conversion-time identity routing is available."""
        if self._conversion_identity_routes_available is None:
            required_tables = [
                "identity_route_partition_metadata",
                "identity_route_partitions",
                "identity_resource_route_bundles",
            ]
            row = self._find_single_row(
                """SELECT count(DISTINCT table_name)
                FROM information_schema.tables
                WHERE table_schema = ?
                  AND table_name IN ?""",
                [self.schema, required_tables],
            )
            self._conversion_identity_routes_available = bool(
                row and row[0] == len(required_tables)
            )
            if self._conversion_identity_routes_available:
                completion = self._find_single_row(
                    f"""SELECT
                        is_complete,
                        route_bitmap_codec,
                        route_bitmap_version,
                        programs,
                        broad_principal_actions
                    FROM {self.schema}.identity_route_partition_metadata"""
                )
                if completion and completion[0] and (
                    completion[1] != ROUTE_BITMAP_CODEC
                    or completion[2] != ROUTE_BITMAP_VERSION
                ):
                    raise RuntimeError(
                        "Unsupported identity route bitmap format: "
                        f"{completion[1]}/{completion[2]}"
                    )
                self._conversion_identity_routes_available = bool(
                    completion
                    and completion[0]
                )
                if self._conversion_identity_routes_available and completion:
                    self._identity_evaluation_programs = tuple(completion[3] or ())
                    self._identity_broad_principal_actions = tuple(
                        completion[4] or ()
                    )
                    if self._conversion_identity_evaluator is not None:
                        self._conversion_identity_evaluator.load_programs(
                            self._identity_evaluation_programs
                        )
                        self._conversion_identity_evaluator.load_broad_principal_actions(
                            self._identity_broad_principal_actions
                        )
                        self._identity_evaluation_programs = ()
                        self._identity_broad_principal_actions = ()
        return self._conversion_identity_routes_available

    def _has_native_conversion_batches(self) -> bool:
        """Return whether preprocessing produced conversion-time native batches."""
        if self._native_conversion_batches_available is None:
            row = self._find_single_row(
                """SELECT EXISTS (
                    SELECT 1
                    FROM information_schema.tables
                    WHERE table_schema = ?
                      AND table_name = 'native_conversion_batches'
                )""",
                [self.schema],
            )
            self._native_conversion_batches_available = bool(row and row[0])
        return self._native_conversion_batches_available

    def iter_native_conversion_batches_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 16,
    ) -> Iterator[tuple]:
        """Stream bounded native inputs through one simple, join-free scan."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    account_id,
                    partition_id,
                    principal_programs,
                    organization_programs,
                    resource_programs,
                    requests
                FROM {self.schema}.native_conversion_batches
                WHERE account_id = ?
                ORDER BY partition_id""",
                [account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def _identity_evaluator(self) -> ConversionIdentityEvaluator:
        """Return the conversion-scoped identity evaluator."""
        if self._conversion_identity_evaluator is None:
            self._conversion_identity_evaluator = ConversionIdentityEvaluator(self)
            self._identity_evaluation_programs = ()
            self._identity_broad_principal_actions = ()
        return self._conversion_identity_evaluator

    def _has_identity_route_outcomes(self) -> bool:
        """Return whether phase 99 completed composite route outcomes."""
        if self._identity_route_outcomes_available is None:
            row = self._find_single_row(
                """SELECT count(*)
                FROM information_schema.columns
                WHERE table_schema = ?
                  AND table_name = 'identity_route_partitions'
                  AND column_name IN (
                      'outcome_route_count',
                      'definite_route_ids',
                      'fallback_route_ids'
                  )""",
                [self.schema],
            )
            self._identity_route_outcomes_available = bool(row and row[0] == 3)
        return self._identity_route_outcomes_available

    def _load_permission_lookup_dimensions(self) -> None:
        """Cache compact principal and action dimensions once per conversion."""
        if self._permission_lookup_actions:
            return
        self._permission_lookup_principals = tuple(
            self._find_all_objects(
                f"""SELECT principal_arn, principal_account_id
                FROM {self.schema}.permission_lookup_principals
                ORDER BY principal_id"""
            )
        )
        self._permission_lookup_actions = tuple(
            self._find_all_objects(
                f"""SELECT action, evaluation_owner
                FROM {self.schema}.permission_lookup_actions
                ORDER BY action_id"""
            )
        )

    def _compact_permission_row(
            self,
            principal_id: int,
            action_id: int,
            resource_arn: str,
            resource_account_id: str | None,
            resource_type: str | None,
            flags: int,
            conditions: str | None,
    ) -> tuple:
        """Reconstruct the existing public permission tuple from compact IDs."""
        principal = self._permission_lookup_principals[principal_id]
        action = self._permission_lookup_actions[action_id]
        return (
            principal[0],
            principal[1],
            action[0],
            resource_arn,
            resource_account_id,
            resource_type,
            bool(flags & 1),
            conditions,
        )

    def _compact_permission_rows_for_resource(
            self,
            resource_arn: str,
            additional_actions: frozenset[str] | None,
    ) -> list[tuple]:
        """Read and reconstruct one indexed compact resource bundle."""
        self._load_permission_lookup_dimensions()
        bundle = self._find_single_row(
            f"""SELECT
                resource_arn,
                resource_account_id,
                resource_type,
                facts
            FROM {self.schema}.permission_resource_bundles
            WHERE resource_arn = ?""",
            [resource_arn],
        )
        if bundle is None:
            return []

        target_arn, target_account_id, target_type, facts = bundle
        rows = []
        for fact in facts:
            action = self._permission_lookup_actions[fact["action_id"]]
            if additional_actions is not None and not (
                action[1] == PermissionEvaluationOwner.RESOURCE_MODEL.value
                or action[0] in additional_actions
            ):
                continue
            rows.append(
                self._compact_permission_row(
                    fact["principal_id"],
                    fact["action_id"],
                    target_arn,
                    target_account_id,
                    target_type,
                    fact["flags"],
                    fact["conditions"],
                )
            )
        return rows

    def _compact_permission_rows_for_principal(
            self,
            principal_arn: str,
    ) -> list[tuple]:
        """Read compact facts for one principal and reconstruct public rows."""
        self._load_permission_lookup_dimensions()
        principal_ids = [
            principal_id
            for principal_id, principal in enumerate(
                self._permission_lookup_principals
            )
            if principal[0] == principal_arn
        ]
        if not principal_ids:
            return []
        fact_rows = self._find_all_objects(
            f"""SELECT
                facts.principal_id,
                facts.action_id,
                resources.resource_arn,
                resources.resource_account_id,
                resources.resource_type,
                facts.flags,
                facts.conditions
            FROM {self.schema}.permission_lookup_facts facts
            JOIN {self.schema}.permission_lookup_resources resources
              USING (resource_id)
            WHERE facts.principal_id IN ?
            ORDER BY
                facts.resource_id,
                facts.action_id,
                facts.principal_id""",
            [principal_ids],
        )
        return [self._compact_permission_row(*row) for row in fact_rows]

    def _iter_compact_identity_final_permissions(
            self,
            resource_account_id: str | None,
            principal_arn: str | None,
            batch_size: int,
    ) -> Iterator[tuple]:
        """Stream compact same-account identity-final permission facts."""
        self._load_permission_lookup_dimensions()
        account_filter = ""
        parameters: list[object] = [
            PermissionEvaluationOwner.IDENTITY_FINAL.value
        ]
        if resource_account_id is not None:
            account_filter = """AND coalesce(
                resources.resource_account_id,
                principals.principal_account_id
            ) = ?"""
            parameters.append(resource_account_id)

        principal_filter = ""
        if principal_arn is not None:
            principal_filter = "AND principals.principal_arn = ?"
            parameters.append(principal_arn)

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    facts.principal_id,
                    facts.action_id,
                    resources.resource_arn,
                    resources.resource_account_id,
                    resources.resource_type,
                    facts.flags,
                    facts.conditions
                FROM {self.schema}.permission_lookup_facts facts
                JOIN {self.schema}.permission_lookup_principals principals
                  USING (principal_id)
                JOIN {self.schema}.permission_lookup_actions actions
                  USING (action_id)
                JOIN {self.schema}.permission_lookup_resources resources
                  USING (resource_id)
                WHERE actions.evaluation_owner = ?
                  AND (
                      resources.resource_account_id IS NULL
                      OR principals.principal_account_id
                          = resources.resource_account_id
                  )
                  {account_filter}
                  {principal_filter}
                ORDER BY
                    coalesce(
                        resources.resource_account_id,
                        principals.principal_account_id
                    ),
                    resources.resource_type,
                    resources.resource_arn,
                    principals.principal_arn,
                    actions.action""",
                parameters,
            )
            while fact_rows := cursor.fetchmany(batch_size):
                for fact_row in fact_rows:
                    yield self._compact_permission_row(*fact_row)
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def _iter_compact_resource_model_permissions_for_account(
            self,
            account_id: str,
            resource_type: str,
            batch_size: int,
    ) -> Iterator[tuple]:
        """Stream one resource type from compact resource-ordered facts."""
        self._load_permission_lookup_dimensions()
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    facts.principal_id,
                    facts.action_id,
                    resources.resource_arn,
                    resources.resource_account_id,
                    resources.resource_type,
                    facts.flags,
                    facts.conditions
                FROM {self.schema}.permission_lookup_facts facts
                JOIN {self.schema}.permission_lookup_resources resources
                  USING (resource_id)
                JOIN {self.schema}.permission_lookup_actions actions
                  USING (action_id)
                WHERE resources.resource_account_id = ?
                  AND resources.resource_type = ?
                  AND actions.evaluation_owner = ?
                ORDER BY
                    facts.resource_id,
                    facts.action_id,
                    facts.principal_id""",
                [
                    account_id,
                    resource_type,
                    PermissionEvaluationOwner.RESOURCE_MODEL.value,
                ],
            )
            while fact_rows := cursor.fetchmany(batch_size):
                for fact_row in fact_rows:
                    yield self._compact_permission_row(*fact_row)
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_identity_final_permissions(
            self,
            resource_account_id: str | None = None,
            *,
            principal_arn: str | None = None,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream same-account identity-final permission facts in dispatch order."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_conversion_identity_routes():
            yield from self._identity_evaluator().iter_permissions(
                output_account_id=resource_account_id,
                principal_arn=principal_arn,
                evaluation_owner=PermissionEvaluationOwner.IDENTITY_FINAL.value,
                same_account=True,
            )
            return
        if self._has_compact_permission_lookup():
            yield from self._iter_compact_identity_final_permissions(
                resource_account_id,
                principal_arn,
                batch_size,
            )
            return

        account_filter = ""
        parameters: list[object] = [
            PermissionEvaluationOwner.IDENTITY_FINAL.value
        ]
        if resource_account_id is not None:
            account_filter = """AND coalesce(
                permissions.resource_account_id,
                permissions.principal_account_id
            ) = ?"""
            parameters.append(resource_account_id)

        principal_filter = ""
        if principal_arn is not None:
            principal_filter = "AND permissions.principal_arn = ?"
            parameters.append(principal_arn)

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM {self.schema}.principal_permission_edges permissions
                JOIN {self.schema}.action_evaluation_routes routes
                  ON routes.action = permissions.action
                WHERE routes.evaluation_owner = ?
                  AND (
                      permissions.resource_account_id IS NULL
                      OR permissions.principal_account_id
                          = permissions.resource_account_id
                  )
                  {account_filter}
                  {principal_filter}
                ORDER BY
                    coalesce(
                        permissions.resource_account_id,
                        permissions.principal_account_id
                    ),
                    permissions.resource_type,
                    permissions.resource_arn,
                    permissions.principal_arn,
                    permissions.action""",
                parameters,
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: Collection[str],
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream identity-final and selected direct grants for one account."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        resource_types = tuple(direct_resource_types)
        if self._has_conversion_identity_routes():
            rows = self._identity_evaluator().permissions(
                principal_account_id=principal_account_id,
                evaluation_owner=PermissionEvaluationOwner.IDENTITY_FINAL.value,
                same_account=True,
            )
            if resource_types:
                rows.extend(
                    self._find_all_objects(
                        f"""SELECT
                            principal_arn,
                            principal_account_id,
                            action,
                            resource_arn,
                            resource_account_id,
                            resource_type,
                            resource_has_policy,
                            conditions
                        FROM {self.schema}.direct_grant_permissions
                        WHERE principal_account_id = ?
                          AND resource_type IN ?
                          AND NOT contains_policy_variables""",
                        [principal_account_id, list(resource_types)],
                    )
                )
            yield from sorted(rows, key=lambda row: (row[0], row[5], row[3], row[2]))
            return
        if self._has_compact_permission_lookup():
            identity_permissions = f"""SELECT
                        principals.principal_arn,
                        principals.principal_account_id,
                        actions.action,
                        resources.resource_arn,
                        resources.resource_account_id,
                        resources.resource_type,
                        (facts.flags & 1) = 1 AS resource_has_policy,
                        facts.conditions
                    FROM {self.schema}.permission_lookup_facts facts
                    JOIN {self.schema}.permission_lookup_principals principals
                      USING (principal_id)
                    JOIN {self.schema}.permission_lookup_actions actions
                      USING (action_id)
                    JOIN {self.schema}.permission_lookup_resources resources
                      USING (resource_id)
                    WHERE actions.evaluation_owner = ?
                      AND principals.principal_account_id = ?
                      AND (
                          resources.resource_account_id IS NULL
                          OR principals.principal_account_id
                              = resources.resource_account_id
                      )"""
        else:
            identity_permissions = f"""SELECT
                        permissions.principal_arn,
                        permissions.principal_account_id,
                        permissions.action,
                        permissions.resource_arn,
                        permissions.resource_account_id,
                        permissions.resource_type,
                        permissions.resource_has_policy,
                        permissions.conditions
                    FROM {self.schema}.principal_permission_edges permissions
                    JOIN {self.schema}.action_evaluation_routes routes
                      ON routes.action = permissions.action
                    WHERE routes.evaluation_owner = ?
                      AND permissions.principal_account_id = ?
                      AND (
                          permissions.resource_account_id IS NULL
                          OR permissions.principal_account_id
                              = permissions.resource_account_id
                      )"""
        additional_permissions = f"""

                UNION ALL

                SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM {self.schema}.s3_identity_fast_permissions permissions
                WHERE permissions.principal_account_id = ?"""
        parameters: list[object] = [
            PermissionEvaluationOwner.IDENTITY_FINAL.value,
            principal_account_id,
            principal_account_id,
        ]
        if resource_types:
            additional_permissions += f"""

                UNION ALL

                SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM {self.schema}.direct_grant_permissions permissions
                WHERE permissions.principal_account_id = ?
                  AND permissions.resource_type IN ?
                  AND NOT permissions.contains_policy_variables"""
            parameters.extend((principal_account_id, list(resource_types)))

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM (
                    {identity_permissions}
                    {additional_permissions}
                ) permissions
                ORDER BY
                    permissions.principal_arn,
                    permissions.resource_type,
                    permissions.resource_arn,
                    permissions.action""",
                parameters,
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    @lru_cache(maxsize=2)
    def account_identity_permission_rows(
            self,
            account_id: str,
    ) -> AccountIdentityPermissionRows | None:
        """Return one shared identity evaluation for all account dispatchers."""
        if self._has_native_conversion_batches():
            return evaluate_native_account_batches(
                account_id,
                self.iter_native_conversion_batches_for_account(account_id),
            )
        if not self._has_conversion_identity_routes():
            return None
        return self._identity_evaluator().account_permission_rows(account_id)

    def account_permission_dispatch_available(self) -> bool:
        """Return whether Account assets own permission edge generation."""
        return (
            self._has_native_conversion_batches()
            or self._has_conversion_identity_routes()
        )

    def iter_final_direct_grant_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            resource_types: Collection[str],
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream SQL-final direct grants added to identity-final account rows."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        selected_resource_types = tuple(resource_types)
        if not selected_resource_types:
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    resource_has_policy,
                    conditions
                FROM {self.schema}.direct_grant_permissions
                WHERE principal_account_id = ?
                  AND resource_type IN ?
                  AND NOT contains_policy_variables
                ORDER BY
                    principal_arn,
                    resource_type,
                    resource_arn,
                    action""",
                [principal_account_id, list(selected_resource_types)],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_direct_grant_permissions_for_account(
            self,
            account_id: str,
            *,
            resource_types: Collection[str],
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream direct grants once for selected account resource families."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        selected_resource_types = tuple(resource_types)
        if not selected_resource_types:
            return
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    authorization_source,
                    boundary_mode,
                    conditions,
                    evaluation_arn,
                    policy_resource_arn,
                    resource_has_policy,
                    requires_python_evaluation,
                    contains_policy_variables
                FROM {self.schema}.direct_grant_permissions
                WHERE resource_account_id = ?
                  AND resource_type IN ?
                ORDER BY resource_arn, action, principal_arn""",
                [account_id, list(selected_resource_types)],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_resource_policy_statements_for_account(
            self,
            account_id: str,
            *,
            resource_types: Collection[str],
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream normalized resource-policy statements once per account."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        selected_resource_types = tuple(resource_types)
        if not selected_resource_types:
            return
        cursor = self.client.cursor()
        try:
            cursor.execute(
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
                    has_not_resource,
                    json_extract_string(
                        to_json(statements),
                        '$.policy_version'
                    ) AS policy_version
                FROM {self.schema}.resource_policy_statements statements
                WHERE resource_account_id = ?
                  AND resource_type IN ?
                ORDER BY policy_resource_arn, statement_id""",
                [account_id, list(selected_resource_types)],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_resource_permission_contexts_for_account(
            self,
            account_id: str,
            *,
            resource_types: Collection[str],
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream preprocessed model state for account-owned permission edges."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        selected_resource_types = tuple(resource_types)
        if not selected_resource_types:
            return
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    resource_arn,
                    resource_type,
                    region,
                    resource_context,
                    state_flag
                FROM {self.schema}.conversion_resource_contexts
                WHERE account_id = ?
                  AND resource_type IN ?
                ORDER BY resource_type, resource_arn""",
                [account_id, list(selected_resource_types)],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    # Permission tuples can be large. Callers only need the current asset's
    # results to be reused across its edge generators.
    @lru_cache(maxsize=2)
    def principal_permissions(
            self, principal_arn: str
    ) -> list[tuple]:
        """Return every normalized permission owned by one principal."""
        if self._has_native_conversion_batches():
            arn_parts = principal_arn.split(":", 5)
            account_id = arn_parts[4] if len(arn_parts) == 6 else ""
            if not account_id:
                return []
            return [
                row
                for row in self.account_identity_permission_rows(account_id).all
                if row[0] == principal_arn
            ]
        if self._has_conversion_identity_routes():
            return self._identity_evaluator().permissions(principal_arn=principal_arn)
        if self._has_compact_permission_lookup():
            return self._compact_permission_rows_for_principal(principal_arn)
        return self._permission_rows("principal_arn = ?", [principal_arn])

    @lru_cache(maxsize=2)
    def principal_evaluation_permissions(
            self,
            principal_arn: str,
    ) -> list[tuple]:
        """Return one principal's fixed action subset for principal evaluation."""
        if self._has_native_conversion_batches():
            return [
                row
                for row in self.principal_permissions(principal_arn)
                if row[2] in PRINCIPAL_EVALUATION_ACTIONS
            ]
        if self._has_conversion_identity_routes():
            return self._identity_evaluator().permissions(
                principal_arn=principal_arn,
                actions=PRINCIPAL_EVALUATION_ACTIONS,
            )
        return self._permission_rows(
            "principal_arn = ?",
            [principal_arn],
            "principal_evaluation_permissions",
        )

    def iter_principal_evaluation_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream one account's principal-evaluation rows grouped by principal."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_native_conversion_batches():
            yield from self.account_identity_permission_rows(
                principal_account_id
            ).principal
            return
        if self._has_conversion_identity_routes():
            yield from self._identity_evaluator().iter_permissions(
                principal_account_id=principal_account_id,
                actions=PRINCIPAL_EVALUATION_ACTIONS,
            )
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    resource_has_policy,
                    conditions
                FROM {self.schema}.principal_evaluation_permissions
                WHERE principal_account_id = ?
                ORDER BY
                    principal_arn,
                    resource_type,
                    resource_arn,
                    action""",
                [principal_account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_eks_composition_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream one account's EKS composition rows grouped by principal."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_native_conversion_batches():
            yield from self.account_identity_permission_rows(
                principal_account_id
            ).eks
            return
        if self._has_conversion_identity_routes():
            yield from self._identity_evaluator().iter_permissions(
                principal_account_id=principal_account_id,
                actions=(
                    "eks:AssociateAccessPolicy",
                    "eks:CreateAccessEntry",
                    "eks:CreateNodegroup",
                    "eks:CreatePodIdentityAssociation",
                ),
            )
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    resource_has_policy,
                    conditions
                FROM {self.schema}.principal_evaluation_permissions
                WHERE principal_account_id = ?
                  AND action IN (
                      'eks:AssociateAccessPolicy',
                      'eks:CreateAccessEntry',
                      'eks:CreateNodegroup',
                      'eks:CreatePodIdentityAssociation'
                  )
                ORDER BY
                    principal_arn,
                    resource_arn,
                    action""",
                [principal_account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    @lru_cache(maxsize=2)
    def permissions_for_resource(
            self, resource_arn: str
    ) -> list[tuple]:
        """Return every normalized permission targeting one graph resource."""
        if self._has_native_conversion_batches():
            arn_parts = resource_arn.split(":", 5)
            account_id = arn_parts[4] if len(arn_parts) == 6 else ""
            if account_id:
                return [
                    row
                    for row in self.account_identity_permission_rows(account_id).all
                    if row[3] == resource_arn
                ]
            return []
        if self._has_conversion_identity_routes():
            return self._identity_evaluator().permissions(output_arn=resource_arn)
        if self._has_compact_permission_lookup():
            return self._compact_permission_rows_for_resource(resource_arn, None)
        return self._permission_rows("resource_arn = ?", [resource_arn])

    @lru_cache(maxsize=2)
    def resource_model_permissions_for_resource(
            self,
            resource_arn: str,
            additional_actions: frozenset[str] = frozenset(),
    ) -> list[tuple]:
        """Return resource-owned permissions plus explicit model prerequisites."""
        if self._has_conversion_identity_routes():
            evaluator = self._identity_evaluator()
            routes = list(evaluator.evaluated_routes(
                output_arn=resource_arn,
                evaluation_owner=PermissionEvaluationOwner.RESOURCE_MODEL.value,
            ))
            if additional_actions:
                routes.extend(
                    evaluator.evaluated_routes(
                        output_arn=resource_arn,
                        actions=additional_actions,
                    )
                )
            return evaluator.consolidate_routes(routes)
        if self._has_compact_permission_lookup():
            return self._compact_permission_rows_for_resource(
                resource_arn,
                additional_actions,
            )
        return [
            row
            for row in self._permission_rows(
                "resource_arn = ?",
                [resource_arn],
            )
            if _EVALUATION_OWNER_BY_ACTION.get(row[2])
            == PermissionEvaluationOwner.RESOURCE_MODEL
            or row[2] in additional_actions
        ]

    def iter_role_resource_model_permissions_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream resource-owned role permissions grouped by target role."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_conversion_identity_routes():
            yield from sorted(
                self._identity_evaluator().permissions(
                    output_account_id=account_id,
                    evaluation_owner=PermissionEvaluationOwner.RESOURCE_MODEL.value,
                    output_resource_type="iam:role",
                ),
                key=lambda row: (row[3], row[2], row[0]),
            )
            return
        if self._has_compact_permission_lookup():
            yield from self._iter_compact_resource_model_permissions_for_account(
                account_id,
                "iam:role",
                batch_size,
            )
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM {self.schema}.principal_permission_edges permissions
                JOIN {self.schema}.action_evaluation_routes routes
                  ON routes.action = permissions.action
                WHERE permissions.resource_account_id = ?
                  AND permissions.resource_type = 'iam:role'
                  AND routes.evaluation_owner = ?
                ORDER BY
                    permissions.resource_arn,
                    permissions.action,
                    permissions.principal_arn""",
                [
                    account_id,
                    PermissionEvaluationOwner.RESOURCE_MODEL.value,
                ],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_role_direct_grant_permissions_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream SQL-final direct grants grouped by their target role."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    authorization_source,
                    boundary_mode,
                    conditions,
                    evaluation_arn,
                    policy_resource_arn,
                    resource_has_policy,
                    requires_python_evaluation,
                    contains_policy_variables
                FROM {self.schema}.direct_grant_permissions
                WHERE resource_account_id = ?
                  AND resource_type = 'iam:role'
                ORDER BY
                    resource_arn,
                    action,
                    principal_arn""",
                [account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_kms_resource_model_permissions_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream resource-owned KMS permissions grouped by target key."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_conversion_identity_routes():
            yield from sorted(
                self._identity_evaluator().permissions(
                    output_account_id=account_id,
                    evaluation_owner=PermissionEvaluationOwner.RESOURCE_MODEL.value,
                    output_resource_type="kms:key",
                ),
                key=lambda row: (row[3], row[2], row[0]),
            )
            return
        if self._has_compact_permission_lookup():
            yield from self._iter_compact_resource_model_permissions_for_account(
                account_id,
                "kms:key",
                batch_size,
            )
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type,
                    permissions.resource_has_policy,
                    permissions.conditions
                FROM {self.schema}.principal_permission_edges permissions
                JOIN {self.schema}.action_evaluation_routes routes
                  ON routes.action = permissions.action
                WHERE permissions.resource_account_id = ?
                  AND permissions.resource_type = 'kms:key'
                  AND routes.evaluation_owner = ?
                ORDER BY
                    permissions.resource_arn,
                    permissions.action,
                    permissions.principal_arn""",
                [
                    account_id,
                    PermissionEvaluationOwner.RESOURCE_MODEL.value,
                ],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_kms_direct_grant_permissions_for_account(
            self,
            account_id: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream SQL-final KMS grants grouped by their target key."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    authorization_source,
                    boundary_mode,
                    conditions,
                    evaluation_arn,
                    policy_resource_arn,
                    resource_has_policy,
                    requires_python_evaluation,
                    contains_policy_variables
                FROM {self.schema}.direct_grant_permissions
                WHERE resource_account_id = ?
                  AND resource_type = 'kms:key'
                ORDER BY
                    resource_arn,
                    action,
                    principal_arn""",
                [account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_kms_key_managers_for_account(
            self,
            account_id: str,
    ) -> Iterator[tuple[str, str | None]]:
        """Return the small key-manager inventory needed by account evaluation."""
        yield from self._find_all_objects(
            f"""SELECT
                json_extract_string(key_metadata, '$.Arn') AS resource_arn,
                json_extract_string(key_metadata, '$.KeyManager') AS key_manager
            FROM {self.schema}.kms_keys
            WHERE account_id = ?
              AND json_extract_string(key_metadata, '$.Arn') IS NOT NULL
            ORDER BY resource_arn""",
            [account_id],
        )

    def iter_kms_key_contexts_for_account(
            self,
            account_id: str,
    ) -> Iterator[tuple[str, str | None, str | None]]:
        """Return the manager and lifecycle state for each collected KMS key."""
        yield from self._find_all_objects(
            f"""SELECT
                json_extract_string(key_metadata, '$.Arn') AS resource_arn,
                json_extract_string(key_metadata, '$.KeyManager') AS key_manager,
                json_extract_string(key_metadata, '$.KeyState') AS key_state
            FROM {self.schema}.kms_keys
            WHERE account_id = ?
              AND json_extract_string(key_metadata, '$.Arn') IS NOT NULL
            ORDER BY resource_arn""",
            [account_id],
        )

    def iter_kms_resolution_contexts_for_account(
            self,
            account_id: str,
    ) -> Iterator[tuple[str, str | None, str | None, str]]:
        """Return key identifiers and aliases for account-batched composition."""
        yield from self._find_all_objects(
            f"""SELECT
                json_extract_string(key_metadata, '$.Arn') AS resource_arn,
                json_extract_string(key_metadata, '$.KeyId') AS key_id,
                json_extract_string(key_metadata, '$.KeyManager') AS key_manager,
                aliases::VARCHAR
            FROM {self.schema}.kms_keys
            WHERE account_id = ?
              AND json_extract_string(key_metadata, '$.Arn') IS NOT NULL
            ORDER BY resource_arn""",
            [account_id],
        )

    def iter_kms_evaluation_contexts_for_account(
            self,
            account_id: str,
    ) -> Iterator[tuple[str, str | None, str | None, str, str | None]]:
        """Return every key field shared by edge and prerequisite evaluation."""
        yield from self._find_all_objects(
            f"""SELECT
                json_extract_string(key_metadata, '$.Arn') AS resource_arn,
                json_extract_string(key_metadata, '$.KeyId') AS key_id,
                json_extract_string(key_metadata, '$.KeyManager') AS key_manager,
                aliases::VARCHAR,
                json_extract_string(key_metadata, '$.KeyState') AS key_state
            FROM {self.schema}.kms_keys
            WHERE account_id = ?
              AND json_extract_string(key_metadata, '$.Arn') IS NOT NULL
            ORDER BY resource_arn""",
            [account_id],
        )

    def iter_kms_resource_policy_statements_for_account(
            self,
            account_id: str,
    ) -> Iterator[tuple]:
        """Stream normalized KMS policy statements grouped by target key."""
        yield from self._find_all_objects(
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
                has_not_resource,
                json_extract_string(
                    to_json(statements),
                    '$.policy_version'
                ) AS policy_version
            FROM {self.schema}.resource_policy_statements statements
            WHERE resource_account_id = ?
              AND resource_type = 'kms:key'
            ORDER BY policy_resource_arn, statement_id""",
            [account_id],
        )

    @lru_cache(maxsize=2)
    def s3_permission_candidates(
            self,
            resource_arn: str,
    ) -> list[tuple]:
        """Return pre-expanded S3 authorization sources for one graph target."""
        conversion_routes = self._has_conversion_identity_routes()
        authorization_filter = (
            "AND authorization_source != 'identity'"
            if conversion_routes
            else ""
        )
        rows = self._find_all_objects(
            f"""SELECT
                principal_arn,
                principal_account_id,
                action,
                resource_arn,
                resource_account_id,
                resource_type,
                authorization_source,
                statement_id,
                condition::VARCHAR,
                boundary_mode,
                conditions,
                evaluation_arn,
                policy_resource_arn,
                resource_has_policy,
                evaluation_complete,
                contains_policy_variables,
                requires_resource_context,
                requires_condition_evaluation
            FROM {self.schema}.s3_permission_candidates
            WHERE resource_arn = ?
              {authorization_filter}""",
            [resource_arn],
        )
        if not conversion_routes:
            return rows

        identity_routes: dict[
            tuple[str, str, str, str, str | None, str, str],
            tuple[bool, ConditionEvidence],
        ] = {}
        for route in self._identity_evaluator().evaluated_routes(
            output_arn=resource_arn,
            evaluation_owner=PermissionEvaluationOwner.RESOURCE_MODEL.value,
            output_resource_type="s3:bucket",
        ):
            key = (
                route.principal_arn,
                route.principal_account_id,
                route.action,
                route.output_arn,
                route.output_account_id,
                route.output_resource_type,
                route.evaluation_arn,
            )
            existing = identity_routes.get(key)
            if existing is None:
                identity_routes[key] = (
                    route.resource_has_policy,
                    route.condition_evidence,
                )
            else:
                identity_routes[key] = (
                    existing[0] or route.resource_has_policy,
                    existing[1].alternative(route.condition_evidence),
                )

        for key, (resource_has_policy, evidence) in identity_routes.items():
            conditions = evidence.to_json()
            rows.append(
                (
                    *key[:6],
                    "identity",
                    None,
                    None,
                    None,
                    conditions,
                    key[6],
                    resource_arn.split("/", 1)[0],
                    resource_has_policy,
                    False,
                    "${" in conditions,
                    "resourcetag/" in conditions.lower(),
                    bool(evidence),
                )
        )
        return sorted(rows, key=lambda row: (row[2], row[0], row[6]))

    def iter_s3_permission_candidates(
            self,
            resource_arn: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream compact S3 requests without materializing a second typed copy."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        if self._has_conversion_identity_routes():
            yield from self.s3_permission_candidates(resource_arn)
            return

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    authorization_source,
                    statement_id,
                    condition::VARCHAR,
                    boundary_mode,
                    conditions,
                    evaluation_arn,
                    policy_resource_arn,
                    resource_has_policy,
                    evaluation_complete,
                    contains_policy_variables,
                    requires_resource_context,
                    requires_condition_evaluation
                FROM {self.schema}.s3_permission_candidates
                WHERE resource_arn = ?""",
                [resource_arn],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    def iter_direct_grant_permissions_for_resource(
            self,
            resource_arn: str,
            *,
            batch_size: int = 2048,
    ) -> Iterator[tuple]:
        """Stream SQL-final direct grants targeting one graph resource."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT
                    principal_arn,
                    principal_account_id,
                    action,
                    resource_arn,
                    resource_account_id,
                    resource_type,
                    authorization_source,
                    boundary_mode,
                    conditions,
                    evaluation_arn,
                    policy_resource_arn,
                    resource_has_policy,
                    requires_python_evaluation,
                    contains_policy_variables
                FROM {self.schema}.direct_grant_permissions
                WHERE resource_arn = ?""",
                [resource_arn],
            )
            while rows := cursor.fetchmany(batch_size):
                yield from rows
        except duckdb.CatalogException as err:
            logger.error("DuckDB lookup failed, missing table: %s", err)
        except duckdb.Error as err:
            logger.error("DuckDB lookup query failed: %s", err)
        finally:
            cursor.close()

    @lru_cache(maxsize=2)
    def permissions_for_account(
            self, account_id: str
    ) -> list[tuple]:
        """Return account-targeted permissions for one resource account."""
        if self._has_native_conversion_batches():
            return [
                row
                for row in self.account_identity_permission_rows(account_id).all
                if row[4] == account_id and row[5] == "aws:account"
            ]
        if self._has_conversion_identity_routes():
            return self._identity_evaluator().permissions(
                output_arn=f"arn:aws:iam::{account_id}:root",
            )
        if self._has_compact_permission_lookup():
            return self._compact_permission_rows_for_resource(
                f"arn:aws:iam::{account_id}:root",
                None,
            )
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
        """Resolve a KMS key ARN and manager from an ID, ARN, or alias."""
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

    @lru_cache(maxsize=256)
    def resource_policy_statements(
            self, resource_arn: str
    ) -> list[tuple]:
        """Return policy statements owned by a resource or its path ancestor."""
        return self._find_all_objects(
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
                has_not_resource,
                json_extract_string(
                    to_json(statements),
                    '$.policy_version'
                ) AS policy_version
            FROM {self.schema}.resource_policy_statements statements
            WHERE policy_resource_arn = ?
               OR starts_with(?, policy_resource_arn || '/')""",
            [resource_arn, resource_arn],
        )

    @lru_cache(maxsize=256)
    def principal_constraint_statements(
            self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        """Return identity and boundary statements for concrete reevaluation."""
        if self._principal_constraint_inputs_available is None:
            row = self._find_single_row(
                """SELECT count(*) = 1
                FROM information_schema.tables
                WHERE table_schema = ?
                  AND table_name = 'principal_constraint_inputs'""",
                [self.schema],
            )
            self._principal_constraint_inputs_available = bool(row and row[0])
        if self._principal_constraint_inputs_available:
            return self.principal_constraint_inputs((principal_arn,))[0].statements

        rows: list[ConstraintPolicyStatementRow] = []
        for table_name in ("policy_statements", "permission_boundary_statements"):
            rows.extend(
                ConstraintPolicyStatementRow(*row)
                for row in self._find_all_objects(
                    f"""SELECT
                        statement_id,
                        policy_eval_type,
                        policy_identifier AS evaluation_scope,
                        policy_identifier,
                        statement_json::VARCHAR,
                        condition::VARCHAR,
                        json_extract_string(
                            to_json(statements),
                            '$.policy_version'
                        ) AS policy_version
                    FROM {self.schema}.{table_name} statements
                    WHERE principal_arn = ?""",
                    [principal_arn],
                )
            )
        return tuple(
            sorted(
                rows,
                key=lambda statement: (
                    statement.evaluation_type,
                    statement.evaluation_scope,
                    statement.statement_id,
                ),
            )
        )

    def principal_constraint_inputs(
            self,
            principal_arns: Collection[str],
    ) -> tuple[PrincipalConstraintInput, ...]:
        """Load unseen principal contexts and constraints in one bounded query."""
        requested = tuple(dict.fromkeys(principal_arns))
        missing = tuple(
            principal_arn
            for principal_arn in requested
            if principal_arn not in self._principal_constraint_inputs
        )
        if missing:
            rows = self._find_all_objects(
                f"""SELECT
                    principal_arn,
                    has_context,
                    account_id,
                    principal_type,
                    username,
                    userid,
                    tags,
                    principal_tags_known,
                    org_id,
                    org_path,
                    has_boundary,
                    statement_id,
                    policy_eval_type,
                    evaluation_scope,
                    policy_identifier,
                    statement_json,
                    condition,
                    policy_version
                FROM {self.schema}.principal_constraint_inputs
                WHERE principal_arn IN ?""",
                [list(missing)],
            )
            statements_by_principal: dict[
                str,
                list[ConstraintPolicyStatementRow],
            ] = {principal_arn: [] for principal_arn in missing}
            condition_values_by_principal: dict[str, tuple | None] = {}
            boundary_principals: set[str] = set()
            for row in rows:
                principal_arn = row[0]
                condition_values_by_principal[principal_arn] = (
                    (
                        row[2],
                        row[3],
                        row[4],
                        row[5],
                        row[6],
                        row[7],
                        row[8],
                        row[9],
                    )
                    if row[1]
                    else None
                )
                if row[10]:
                    boundary_principals.add(principal_arn)
                if row[11] is not None:
                    statements_by_principal[principal_arn].append(
                        ConstraintPolicyStatementRow(*row[11:18])
                    )

            for principal_arn in missing:
                self._principal_constraint_inputs[principal_arn] = (
                    PrincipalConstraintInput(
                        principal_arn=principal_arn,
                        condition_values=condition_values_by_principal.get(
                            principal_arn
                        ),
                        has_boundary=principal_arn in boundary_principals,
                        statements=tuple(
                            sorted(
                                statements_by_principal[principal_arn],
                                key=lambda statement: (
                                    statement.evaluation_type,
                                    statement.evaluation_scope,
                                    statement.statement_id,
                                ),
                            )
                        ),
                    )
                )

        return tuple(
            self._principal_constraint_inputs[principal_arn]
            for principal_arn in requested
        )

    @lru_cache
    def organization_constraint_statements(
            self,
            policy_eval_type: str,
            account_id: str,
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        """Return effective SCP or RCP statements for concrete reevaluation."""
        return tuple(
            ConstraintPolicyStatementRow(*row)
            for row in self._find_all_objects(
                f"""SELECT
                    statement_id,
                    policy_eval_type,
                    attachment_target_id AS evaluation_scope,
                    policy_id AS policy_identifier,
                    statement_json::VARCHAR,
                    condition::VARCHAR,
                    json_extract_string(
                        to_json(statements),
                        '$.policy_version'
                    ) AS policy_version
                FROM {self.schema}.organization_policy_statements statements
                WHERE policy_eval_type = ?
                  AND target_account_id = ?""",
                [policy_eval_type, account_id],
            )
        )

    @lru_cache
    def organization_policy_scopes(
            self,
            policy_eval_type: str,
            account_id: str,
    ) -> tuple[str, ...]:
        """Return every required organization attachment scope for an account."""
        return tuple(
            dict.fromkeys(
                row[0]
                for row in self._find_all_objects(
                    f"""SELECT attachment_target_id
                FROM {self.schema}.effective_organization_policy_accounts
                WHERE policy_eval_type = ?
                  AND target_account_id = ?
                  AND policy_document IS NOT NULL""",
                    [policy_eval_type, account_id],
                )
            )
        )
