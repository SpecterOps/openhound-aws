from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import replace
from functools import lru_cache, partial
from itertools import groupby, islice, zip_longest
from typing import Any

import duckdb
from dlt.common import json
from duckdb import DuckDBPyConnection

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.lookup import LookupManager  # type: ignore[import-untyped]

from openhound_aws.errors import OperationalError
from openhound_aws.permissions.native_evaluation import (
    evaluate_native_account_batches,
)
from openhound_aws.permissions.types import (
    AccountPermissionRows,
    ConstraintPolicyStatementRow,
    PrincipalConstraintInput,
    S3ConversionPartition,
    S3ObjectPermissionRequestRow,
    S3PermissionCandidateRow,
)


class _ReplayableRows[T](Iterable[T]):
    """Reopen a bounded cursor for each pass over a bucket's scalar rows."""

    def __init__(self, rows: Callable[[], Iterator[T]]) -> None:
        self._rows = rows

    def __iter__(self) -> Iterator[T]:
        return self._rows()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, (list, tuple, _ReplayableRows)):
            return NotImplemented
        missing = object()
        return all(
            left == right for left, right in zip_longest(self, other, fillvalue=missing)
        )

    def __getitem__(self, index: int) -> T:
        if index < 0:
            index += sum(1 for _ in self)
        if index < 0:
            raise IndexError(index)
        try:
            return next(islice(self, index, index + 1))
        except StopIteration:
            raise IndexError(index) from None


class AWSLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "aws"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client
        self._principal_constraint_inputs: dict[str, PrincipalConstraintInput] = {}
        # Caches belong to this database snapshot and are released with the lookup.
        self.account_organization = lru_cache(maxsize=128)(
            self._load_account_organization
        )
        self.principal_condition_values = lru_cache(maxsize=16384)(
            self._load_principal_condition_values
        )
        self.principal_resource_tags = lru_cache(maxsize=16384)(
            self._load_principal_resource_tags
        )
        self.resource_condition_tags = lru_cache(maxsize=256)(
            self._load_resource_condition_tags
        )
        self.iam_principal_exists = lru_cache(maxsize=16384)(
            self._load_iam_principal_exists
        )
        self.role_trusted_services = lru_cache(maxsize=2)(
            self._load_role_trusted_services
        )
        self.instance_profile_role = lru_cache(maxsize=128)(
            self._load_instance_profile_role
        )
        self.account_exists = lru_cache(maxsize=128)(self._load_account_exists)
        self.saml_role_target = lru_cache(maxsize=16384)(self._load_saml_role_target)
        self.permission_boundary = lru_cache(maxsize=16384)(
            self._load_permission_boundary
        )
        self.policy_document = lru_cache(maxsize=256)(self._load_policy_document)
        self.principal_policy_relationships = lru_cache(maxsize=2)(
            self._load_principal_policy_relationships
        )
        self.group = lru_cache(maxsize=128)(self._load_group)
        self.account_permission_rows = lru_cache(maxsize=2)(
            self._load_account_permission_rows
        )
        self.principal_constraint_statements = lru_cache(maxsize=256)(
            self._load_principal_constraint_statements
        )
        self.organization_constraint_statements = lru_cache(maxsize=128)(
            self._load_organization_constraint_statements
        )
        self.organization_policy_scopes = lru_cache(maxsize=128)(
            self._load_organization_policy_scopes
        )

    def _iter_objects(self, query: str, parameters: list[str]) -> Iterator[tuple]:
        cursor = self.client.cursor()
        try:
            cursor.execute(query, parameters)
            while rows := cursor.fetchmany(64):
                yield from rows
        finally:
            cursor.close()

    def _find_all_objects(self, *args: Any) -> list[tuple]:
        try:
            self.client.execute(*args)
            return self.client.fetchall()
        except duckdb.OutOfMemoryException:
            raise
        except duckdb.CatalogException as err:
            raise OperationalError(
                "AWS conversion lookup is missing a required table; rerun preprocessing with this collector version"
            ) from err
        except duckdb.Error as err:
            raise OperationalError(
                "AWS conversion lookup query failed; check the lookup database and rerun preprocessing"
            ) from err

    def _find_single_object(self, *args: Any) -> str | None:
        row = self._find_single_row(*args)
        return str(row[0]) if row else None

    def _find_single_row(self, *args) -> tuple | None:
        """Execute a lookup and fail explicitly when the database cannot be read."""
        try:
            self.client.execute(*args)
            result = self.client.fetchone()
            return result if result else None

        except duckdb.CatalogException as err:
            raise OperationalError(
                "AWS conversion lookup is missing a required table; rerun preprocessing with this collector version"
            ) from err

        except duckdb.OutOfMemoryException:
            raise
        except duckdb.Error as err:
            raise OperationalError(
                "AWS conversion lookup query failed; check the lookup database and rerun preprocessing"
            ) from err

    def _load_account_organization(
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

    def _load_saml_role_target(
        self, role_arn: str, provider_arn: str, acs_url: str
    ) -> tuple[str, str | None] | None:
        """Return the issuer and management account of one accepted SAML target.

        Preprocessing accepts a role/provider/ACS tuple only when the trust
        grants it exactly and the provider metadata is complete. A tuple that it
        rejected has no row.
        """
        return self._find_single_row(
            f"""SELECT issuer_entity_id, management_account_id
            FROM {self.schema}.saml_role_targets
            WHERE role_arn = ? AND provider_arn = ? AND acs_url = ?;
            """,
            [role_arn, provider_arn, acs_url],
        )

    def organization_account_name(self, account_id: str) -> str | None:
        """Return the Organizations account name when it was collected."""
        row = self._find_single_row(
            f"""SELECT max(child_name)
            FROM {self.schema}.organization_relationships
            WHERE child_id = ? AND child_type = 'ACCOUNT';
            """,
            [account_id],
        )
        return row[0] if row else None

    def account_s3_read_status(self, account_id: str) -> list[tuple[str, str, bool]]:
        """Return support-read completeness for the owning account node."""
        return self._find_all_objects(
            f"""SELECT
                collection_errors,
                unknown_attributes,
                collection_partial
            FROM {self.schema}.s3_account_public_access_blocks
            WHERE account_id = ?;
            """,
            [account_id],
        )

    # Wildcard resource policies revisit every principal for multiple actions.
    # Fit a quota-sized account inventory, evicting entries across accounts.
    def _load_principal_condition_values(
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

    def _load_principal_resource_tags(self, principal_arn: str) -> str | None:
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

    def _load_resource_condition_tags(self, resource_arn: str) -> str | None:
        """Return known tags for a collected condition-evaluation resource."""
        return self._find_single_object(
            f"""SELECT tags::VARCHAR
            FROM {self.schema}.resource_condition_context
            WHERE resource_arn = ?
              AND resource_tags_known;""",
            [resource_arn],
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
            condition_values = tuple(row[2:10]) if row[1] else None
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

    def _load_iam_principal_exists(self, principal_arn: str) -> tuple[bool] | None:
        """Return whether an explicit IAM principal endpoint was collected."""
        return self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.principal_condition_context
                WHERE principal_arn = ?
            );""",
            [principal_arn],
        )

    def _iter_s3_object_requests(
        self, bucket_arn: str
    ) -> Iterator[S3ObjectPermissionRequestRow]:
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT principal_arn, principal_account_id, action
                FROM {self.schema}.s3_object_permission_requests
                WHERE bucket_arn = ? ORDER BY principal_arn, action""",
                [bucket_arn],
            )
            while rows := cursor.fetchmany(64):
                yield from (S3ObjectPermissionRequestRow(*row) for row in rows)
        finally:
            cursor.close()

    def _iter_s3_candidates(
        self, bucket_arn: str
    ) -> Iterator[S3PermissionCandidateRow]:
        cursor = self.client.cursor()
        try:
            cursor.execute(
                f"""SELECT principal_arn, principal_account_id, action,
                    resource_arn, resource_account_id, resource_type,
                    authorization_source, statement_id, condition::VARCHAR,
                    boundary_mode, conditions, evaluation_arn, policy_resource_arn,
                    resource_has_policy, evaluation_complete, contains_policy_variables,
                    requires_resource_context, requires_condition_evaluation
                FROM {self.schema}.s3_permission_candidates
                WHERE resource_arn = ? AND authorization_source != 'identity'
                ORDER BY principal_arn, action, authorization_source""",
                [bucket_arn],
            )
            while rows := cursor.fetchmany(64):
                yield from (
                    S3PermissionCandidateRow.from_lookup_row(row) for row in rows
                )
        finally:
            cursor.close()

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
                    NULL AS candidates,
                    statements,
                    NULL AS object_requests,
                    object_arns
                FROM {self.schema}.conversion_s3_partitions
                WHERE account_id = ?
                ORDER BY bucket_arn, partition_id""",
                [account_id],
            )
            while rows := cursor.fetchmany(batch_size):
                for row in rows:
                    partition = S3ConversionPartition.from_lookup_row(row)
                    if partition.partition_id == 0:
                        bucket_arn = partition.bucket_arn
                        partition = replace(
                            partition,
                            candidates=_ReplayableRows(
                                partial(self._iter_s3_candidates, bucket_arn)
                            ),
                            object_requests=_ReplayableRows(
                                partial(self._iter_s3_object_requests, bucket_arn)
                            ),
                        )
                    yield partition
        except duckdb.CatalogException as err:
            raise OperationalError(
                "AWS conversion lookup is missing a required table; rerun preprocessing with this collector version"
            ) from err
        except duckdb.OutOfMemoryException:
            raise
        except duckdb.Error as err:
            raise OperationalError(
                "AWS conversion lookup query failed; check the lookup database and rerun preprocessing"
            ) from err
        finally:
            cursor.close()

    def external_role_trust_accounts(
        self, account_id: str
    ) -> _ReplayableRows[tuple[str]]:
        """Return collected external accounts structurally trusted by this account."""
        return _ReplayableRows(
            partial(
                self._iter_objects,
                f"""SELECT
                trusted_account_id
            FROM {self.schema}.external_role_trust_accounts
            WHERE source_account_id = ?
            ORDER BY trusted_account_id;
            """,
                [account_id],
            )
        )

    def _load_role_trusted_services(
        self,
        account_id: str,
    ) -> _ReplayableRows[tuple[str, str]]:
        """Return raw role/service trust pairs for one collected account."""
        return _ReplayableRows(
            partial(
                self._iter_objects,
                f"""SELECT
                role_arn,
                trusted_service
            FROM {self.schema}.role_trusted_services
            WHERE account_id = ?
            ORDER BY role_arn, trusted_service;
            """,
                [account_id],
            )
        )

    def organization_policy_accounts(
        self, policy_eval_type: str, policy_id: str
    ) -> _ReplayableRows[tuple[str]]:
        """Return accounts structurally covered by one SCP or RCP."""
        return _ReplayableRows(
            partial(
                self._iter_objects,
                f"""SELECT
                target_account_id
            FROM {self.schema}.organization_policy_account_edges
            WHERE policy_eval_type = ?
              AND policy_id = ?
            ORDER BY target_account_id;
            """,
                [policy_eval_type, policy_id],
            )
        )

    def _load_instance_profile_role(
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

    def eks_irsa_roles(self, cluster_arn: str) -> _ReplayableRows[tuple[str, str, str]]:
        """Return structurally matched IRSA roles, issuers, and trust conditions."""
        return _ReplayableRows(
            partial(
                self._iter_objects,
                f"""SELECT
                role_arn,
                oidc_issuer,
                conditions
            FROM {self.schema}.eks_irsa_role_edges
            WHERE cluster_arn = ?
            ORDER BY role_arn;
            """,
                [cluster_arn],
            )
        )

    def _load_account_exists(self, account_id: str) -> tuple[bool] | None:
        """Return whether the account is present in the collected account inventory."""
        return self._find_single_row(
            f"""SELECT EXISTS (
                SELECT 1
                FROM {self.schema}.accounts
                WHERE account_id = ?
            );""",
            [account_id],
        )

    def _load_permission_boundary(self, principal_arn: str) -> str | None:
        """Return the managed-policy ARN attached as a principal boundary."""
        return self._find_single_object(
            f"""SELECT
                boundary_policy_arn
            FROM {self.schema}.permission_boundaries
            WHERE principal_arn = ?;
            """,
            [principal_arn],
        )

    def _load_policy_document(self, policy_arn: str) -> str | None:
        """Return a collected managed-policy document by ARN."""
        return self._find_single_object(
            f"""SELECT policy_document::VARCHAR
            FROM {self.schema}.policies
            WHERE arn = ? AND policy_document IS NOT NULL;""",
            [policy_arn],
        )

    def _load_principal_policy_relationships(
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

    def _load_group(self, account_id: str | None, group_name: str) -> str | None:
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

    def iter_native_conversion_batches_for_account(
        self,
        account_id: str,
        *,
        batch_size: int = 8192,
    ) -> Iterator[tuple]:
        """Form native batches with at most 1,024 request/source payloads.

        Sources are resource-local in storage and remapped to chunk-local indexes
        before Rust sees them, so grant counts never enlarge resource programs.
        """
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")
        header_cursor = self.client.cursor()
        resource_cursor = self.client.cursor()
        request_cursor = self.client.cursor()
        organization_cursor = self.client.cursor()
        source_cursor = self.client.cursor()
        fields = (
            "principal_id",
            "action",
            "resource_id",
            "scp_program_id",
            "rcp_program_id",
            "authorization_source_id",
            "output_arn",
            "output_account_id",
            "output_resource_type",
            "resource_has_policy",
            "same_account",
            "consumer",
            "require_identity_allow",
            "evaluate_resource_policy",
            "require_resource_policy_allow",
            "require_boundary_allow",
        )
        try:
            header_cursor.execute(
                f"""SELECT principal_partition_id, principal_programs, organization_programs
                FROM {self.schema}.native_conversion_account_headers
                WHERE account_id = ? ORDER BY principal_partition_id""",
                [account_id],
            )
            while header := header_cursor.fetchone():
                request_cursor.execute(
                    f"""SELECT partition_id, {", ".join(fields)}
                    FROM {self.schema}.native_conversion_requests
                    WHERE account_id = ? AND principal_partition_id = ?
                    ORDER BY partition_id""",
                    [account_id, header[0]],
                )
                rows = (
                    row
                    for chunk in iter(lambda: request_cursor.fetchmany(batch_size), [])
                    for row in chunk
                )
                for partition_id, partition_rows in groupby(
                    rows, key=lambda row: row[0]
                ):
                    resource_row = resource_cursor.execute(
                        f"""SELECT resource_programs
                        FROM {self.schema}.native_conversion_resource_batches
                        WHERE partition_id = ?""",
                        [partition_id],
                    ).fetchone()
                    if resource_row is None:
                        raise RuntimeError(
                            f"native resource batch {partition_id} is missing"
                        )
                    while chunk := list(islice(partition_rows, min(batch_size, 1024))):
                        requests = [
                            dict(zip(fields, row[1:], strict=True)) for row in chunk
                        ]
                        sentinel = 2**32 - 1
                        program_ids = sorted(
                            {
                                request[key]
                                for request in requests
                                for key in ("scp_program_id", "rcp_program_id")
                                if request[key] != sentinel
                            }
                        )
                        programs = organization_cursor.execute(
                            f"""SELECT program_id, program
                            FROM {self.schema}.native_conversion_organization_programs
                            WHERE account_id = ? AND program_id IN ? ORDER BY program_id""",
                            [account_id, program_ids],
                        ).fetchall()
                        if len(programs) != len(program_ids):
                            raise RuntimeError("native organization program is missing")
                        local_ids = {
                            row[0]: index for index, row in enumerate(programs)
                        }
                        for request in requests:
                            for key in ("scp_program_id", "rcp_program_id"):
                                request[key] = local_ids.get(request[key], sentinel)
                        resource_programs = resource_row[0]
                        source_keys = sorted(
                            {
                                (
                                    request["resource_id"],
                                    request["authorization_source_id"],
                                )
                                for request in requests
                                if request["authorization_source_id"] != sentinel
                            }
                        )
                        if source_keys:
                            # Fetch at most one source per request. Resource-wide
                            # grant arrays never cross the Python/Rust boundary.
                            sources = source_cursor.execute(
                                f"""SELECT resource_id, source_id, program
                                FROM {self.schema}.native_conversion_authorization_sources
                                WHERE partition_id = ? AND (resource_id, source_id) IN (
                                    SELECT unnest(?), unnest(?)
                                ) ORDER BY resource_id, source_id""",
                                [
                                    partition_id,
                                    [key[0] for key in source_keys],
                                    [key[1] for key in source_keys],
                                ],
                            ).fetchall()
                            if len(sources) != len(source_keys):
                                raise RuntimeError(
                                    "native authorization source is missing"
                                )
                            payloads = [
                                json.loads(program) for program in resource_programs
                            ]
                            source_ids = {}
                            for resource_id, source_id, program in sources:
                                selected = payloads[resource_id][
                                    "authorization_sources"
                                ]
                                source_ids[(resource_id, source_id)] = len(selected)
                                selected.append(json.loads(program))
                            for request in requests:
                                if request["authorization_source_id"] != sentinel:
                                    request["authorization_source_id"] = source_ids[
                                        (
                                            request["resource_id"],
                                            request["authorization_source_id"],
                                        )
                                    ]
                            resource_programs = [
                                json.dumps(payload) for payload in payloads
                            ]
                        yield (
                            account_id,
                            partition_id,
                            header[1],
                            [row[1] for row in programs],
                            resource_programs,
                            requests,
                        )
        except duckdb.OutOfMemoryException:
            raise
        except duckdb.Error as err:
            raise RuntimeError(
                "native conversion lookup failed; run preprocessing with the current "
                "OpenHound AWS version"
            ) from err
        finally:
            source_cursor.close()
            organization_cursor.close()
            request_cursor.close()
            resource_cursor.close()
            header_cursor.close()

    def _load_account_permission_rows(
        self,
        account_id: str,
    ) -> AccountPermissionRows:
        """Return one shared native evaluation for all projection handlers."""
        return evaluate_native_account_batches(
            account_id,
            self.iter_native_conversion_batches_for_account(account_id),
            connection=self.client,
        )

    def ssm_kms_permission_rows(self, account_id: str) -> Iterable[tuple]:
        """Authorize KMS prerequisites in SSM forwarding context, separately from direct calls."""
        return evaluate_native_account_batches(
            account_id,
            self.iter_native_conversion_batches_for_account(account_id),
            kms_via_ssm=True,
            connection=self.client,
        ).kms

    def iter_resource_permission_contexts_for_account(
        self,
        account_id: str,
        *,
        resource_types: Collection[str],
        batch_size: int = 64,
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
            raise OperationalError(
                "AWS conversion lookup is missing a required table; rerun preprocessing with this collector version"
            ) from err
        except duckdb.OutOfMemoryException:
            raise
        except duckdb.Error as err:
            raise OperationalError(
                "AWS conversion lookup query failed; check the lookup database and rerun preprocessing"
            ) from err
        finally:
            cursor.close()

    def iter_kms_evaluation_contexts_for_account(
        self,
        account_id: str,
    ) -> Iterator[tuple[str, str | None, str | None, str, str | None]]:
        """Return every key field shared by edge and prerequisite evaluation."""
        cursor = self.client.cursor()
        try:
            cursor.execute(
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
            while rows := cursor.fetchmany(64):
                yield from rows
        finally:
            cursor.close()

    def _load_principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        """Return identity and boundary statements for concrete reevaluation."""
        return self.principal_constraint_inputs((principal_arn,))[0].statements

    def principal_constraint_inputs(
        self,
        principal_arns: Collection[str],
    ) -> tuple[PrincipalConstraintInput, ...]:
        """Load unseen principal contexts and constraints in one bounded query."""
        requested = tuple(dict.fromkeys(principal_arns))
        if len(self._principal_constraint_inputs) + len(requested) > 128:
            self._principal_constraint_inputs.clear()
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

    def _load_organization_constraint_statements(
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

    def _load_organization_policy_scopes(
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
