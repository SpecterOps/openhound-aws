import logging
from collections.abc import Iterable, Sequence
from pathlib import Path
from time import perf_counter
from typing import Any

import duckdb

from openhound_aws.permissions.catalog import (
    PERMISSION_DEFINITIONS,
    action_target_rule_rows,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)

logger = logging.getLogger(__name__)

SQL_TRANSFORMS_PATH = Path(__file__).parent / "sql"

POLICY_NORMALIZATION_TRANSFORMS = (
    "00_catalogs_and_resources.sql",
    "10_policy_macros.sql",
    "20_policy_inputs.sql",
    "30_policy_statements.sql",
    "45_s3_authorization_context.sql",
    "40_condition_evaluation.sql",
    "47_s3_cross_account_identity_targets.sql",
)

PERMISSION_REQUEST_TRANSFORMS = (
    "49_permission_dimensions.sql",
    "50_policy_selector_patterns.sql",
    "55_s3_direct_grant_candidates.sql",
    "56_native_independent_permission_requests.sql",
    "60_conversion_policy_routes.sql",
    "61_native_policy_evaluation.sql",
    "62_native_conversion_handoff.sql",
)

SERVICE_INPUT_TRANSFORMS = (
    "97_saml_role_targets.sql",
    "98_service_relationships.sql",
    "99_lookup_tables.sql",
    "99_conversion_resource_contexts.sql",
    "105_service_permission_candidates.sql",
    "106_s3_object_permission_requests.sql",
    "106_conversion_s3_partitions.sql",
)

LOOKUP_FINALIZATION_TRANSFORMS = ("110_lookup_indexes.sql",)

SQL_TRANSFORM_STAGES = (
    ("policy normalization", POLICY_NORMALIZATION_TRANSFORMS),
    ("permission requests", PERMISSION_REQUEST_TRANSFORMS),
    ("service conversion inputs", SERVICE_INPUT_TRANSFORMS),
    ("lookup finalization", LOOKUP_FINALIZATION_TRANSFORMS),
)

SQL_TRANSFORMS_FILES = tuple(
    filename for _, stage_files in SQL_TRANSFORM_STAGES for filename in stage_files
)


def _read_sql(filename: str, schema: str) -> str:
    """Load static SQL and resolve its trusted schema placeholder."""
    return (
        SQL_TRANSFORMS_PATH.joinpath(filename)
        .read_text(encoding="utf-8")
        .replace("__SCHEMA__", schema)
    )


def _execute_sql(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    filename: str,
    parameters: Sequence[Any] | None = None,
) -> duckdb.DuckDBPyConnection:
    """Execute one static SQL file with optional bound values."""
    query = _read_sql(filename, schema)
    if parameters is None:
        if filename == "110_lookup_indexes.sql":
            # ART construction cannot always fit even when the underlying scalar
            # tables spilled successfully. Indexes only accelerate lookups: an
            # unaffordable index may be omitted without losing a single row.
            for statement in con.extract_statements(query):
                try:
                    con.execute(statement)
                except duckdb.OutOfMemoryException:
                    logger.warning(
                        "Skipping optional lookup index: insufficient DuckDB memory"
                    )
            return con
        return con.execute(query)
    return con.execute(query, parameters)


def _executemany_sql(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    filename: str,
    parameters: Iterable[Sequence[Any]],
) -> duckdb.DuckDBPyConnection:
    """Execute one static parameterized statement for Python-owned rows."""
    return con.executemany(_read_sql(filename, schema), parameters)


def create_permission_catalogs(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Materialize the modeled actions used by preprocessing and conversion."""
    _execute_sql(con, schema, "00_permission_catalog_tables.sql")
    _executemany_sql(
        con,
        schema,
        "00_insert_action_resource_type.sql",
        (
            (definition.action, resource_type)
            for definition in PERMISSION_DEFINITIONS
            for resource_type in sorted(definition.resource_types)
        ),
    )
    _executemany_sql(
        con,
        schema,
        "00_insert_action_route.sql",
        (
            (
                definition.action,
                definition.projection.value,
                definition.projection.dispatch_to_resource_account,
                definition.accepts_resource_policy,
                definition.resource_policy_mode.value,
            )
            for definition in PERMISSION_DEFINITIONS
        ),
    )
    _executemany_sql(
        con,
        schema,
        "00_insert_action_target_rule.sql",
        action_target_rule_rows(),
    )
    _executemany_sql(
        con,
        schema,
        "00_insert_principal_evaluation_action.sql",
        ((action,) for action in sorted(PRINCIPAL_EVALUATION_ACTIONS)),
    )


def _identity_target_count(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> int:
    row = _execute_sql(
        con,
        schema,
        "60_identity_route_target_count.sql",
    ).fetchone()
    return int(row[0]) if row else 0


def materialize_identity_candidate_routes(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    *,
    batch_targets: int = 500,
) -> None:
    """Bound both principal/statement and target expansion before wide joins."""
    if batch_targets < 1:
        raise ValueError("batch_targets must be greater than zero")

    target_count = _identity_target_count(con, schema)
    _execute_sql(con, schema, "60_identity_route_setup.sql")
    row = _execute_sql(con, schema, "60_identity_principal_batch_count.sql").fetchone()
    for start in range(0, int(row[0]) if row else 0, 32):
        _execute_sql(
            con, schema, "60_identity_principal_batch_select.sql", [start, start + 32]
        )
        _execute_sql(con, schema, "60_identity_selector_batch_select.sql")
        for target_start in range(0, target_count, batch_targets):
            target_end = min(target_count, target_start + batch_targets)
            _execute_sql(
                con,
                schema,
                "60_identity_selector_target_map_batch.sql",
                [target_start, batch_targets, target_start, target_end],
            )
            _execute_sql(
                con,
                schema,
                "60_identity_candidate_route_batch.sql",
                [
                    target_start // batch_targets,
                    target_start,
                    target_end,
                    target_start,
                    target_end,
                ],
            )

    _execute_sql(con, schema, "60_identity_route_cleanup.sql")


def materialize_identity_action_routes(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Bound wildcard and NotAction expansion before target routing."""
    _execute_sql(con, schema, "60_identity_action_setup.sql")
    row = _execute_sql(con, schema, "60_identity_action_batch_count.sql").fetchone()
    for start in range(0, int(row[0]) if row else 0, 256):
        _execute_sql(
            con, schema, "60_identity_action_batch_select.sql", [start, start + 256]
        )
        _execute_sql(con, schema, "60_identity_action_batch.sql")


def materialize_principal_programs(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Bound the number of nonspillable ordered statement aggregates in flight."""
    _execute_sql(con, schema, "61_native_principal_program_setup.sql")
    row = _execute_sql(con, schema, "61_native_principal_batch_count.sql").fetchone()
    for start in range(0, int(row[0]) if row else 0, 64):
        _execute_sql(
            con, schema, "61_native_principal_batch_select.sql", [start, start + 64]
        )
        _execute_sql(con, schema, "61_native_principal_program_batch.sql")
    # The empty collection still needs the temporary table for uniform cleanup.
    _execute_sql(con, schema, "61_native_principal_batch_select.sql", [0, 0])
    _execute_sql(con, schema, "61_native_principal_batch_cleanup.sql")


def materialize_resource_programs(con: duckdb.DuckDBPyConnection, schema: str) -> None:
    """Serialize organization and resource policy lists in fixed-size groups."""
    _execute_sql(con, schema, "61_native_program_setup.sql")
    row = _execute_sql(con, schema, "61_native_organization_batch_count.sql").fetchone()
    for start in range(0, int(row[0]) if row else 0, 64):
        _execute_sql(
            con, schema, "61_native_organization_program_batch.sql", [start, start + 64]
        )
    _execute_sql(con, schema, "61_native_resource_program_setup.sql")
    row = _execute_sql(con, schema, "61_native_resource_batch_count.sql").fetchone()
    for start in range(0, int(row[0]) if row else 0, 64):
        _execute_sql(
            con, schema, "61_native_resource_batch_select.sql", [start, start + 64]
        )
        _execute_sql(con, schema, "61_native_resource_program_batch.sql")


def materialize_conversion_headers(con: duckdb.DuckDBPyConnection, schema: str) -> None:
    """Bound list aggregation during handoff as well as program compilation."""
    _execute_sql(con, schema, "62_native_handoff_setup.sql")
    offset = 0
    while rows := _execute_sql(
        con, schema, "62_native_account_header_keys.sql", [offset]
    ).fetchall():
        for account_id, partition_id in rows:
            _execute_sql(
                con,
                schema,
                "62_native_account_header_batch.sql",
                [account_id, partition_id],
            )
        offset += len(rows)
    row = _execute_sql(con, schema, "62_native_resource_handoff_count.sql").fetchone()
    for partition_id in range(int(row[0]) if row else 0):
        _execute_sql(
            con, schema, "62_native_resource_handoff_batch.sql", [partition_id]
        )


def materialize_s3_principal_inputs(
    con: duckdb.DuckDBPyConnection, schema: str
) -> None:
    """Serialize S3 principal context with bounded ordered aggregate state."""
    _execute_sql(con, schema, "106_s3_principal_setup.sql")
    row = _execute_sql(con, schema, "106_s3_principal_batch_count.sql").fetchone()
    # Execute an empty batch too, so sparse collections get the same typed table.
    for start in range(0, max(1, int(row[0]) if row else 0), 64):
        _execute_sql(
            con, schema, "106_s3_principal_batch_select.sql", [start, start + 64]
        )
        _execute_sql(con, schema, "106_s3_principal_program_batch.sql")
    _execute_sql(con, schema, "106_s3_principal_cleanup.sql")


def materialize_s3_partitions(con: duckdb.DuckDBPyConnection, schema: str) -> None:
    """Bound total policy/object list state; leave requests and candidates scalar."""
    _execute_sql(con, schema, "106_conversion_s3_partitions.sql")
    row = _execute_sql(con, schema, "106_s3_partition_counts.sql").fetchone()
    assert row is not None
    buckets, objects = row
    for start in range(0, max(1, buckets), 64):
        _execute_sql(con, schema, "106_s3_bucket_batch_select.sql", [start, start + 64])
        _execute_sql(con, schema, "106_s3_bucket_partition_batch.sql")
    for start in range(0, objects, 65536):
        _execute_sql(
            con, schema, "106_s3_object_batch_select.sql", [start, start + 65536]
        )
        _execute_sql(con, schema, "106_s3_object_partition_batch.sql")
    _execute_sql(con, schema, "106_s3_partition_cleanup.sql")


def materialize_account_organization_context(
    con: duckdb.DuckDBPyConnection, schema: str
) -> None:
    """Bound the total ordered hierarchy string state before principal context."""
    _execute_sql(con, schema, "40_account_context_setup.sql")
    row = _execute_sql(con, schema, "40_account_context_count.sql").fetchone()
    assert row is not None
    count = row[0]
    for start in range(0, max(1, count), 64):
        _execute_sql(con, schema, "40_account_context_select.sql", [start, start + 64])
        _execute_sql(con, schema, "40_account_context_batch.sql")
    _execute_sql(con, schema, "40_account_context_cleanup.sql")


def materialize_s3_identity_actions(
    con: duckdb.DuckDBPyConnection, schema: str
) -> None:
    """Bound correlated action/pattern expansion before scalar bucket routing."""
    _execute_sql(con, schema, "106_s3_identity_action_setup.sql")
    row = _execute_sql(con, schema, "106_s3_identity_action_count.sql").fetchone()
    assert row is not None
    count = row[0]
    for start in range(0, max(1, count), 256):
        _execute_sql(
            con, schema, "106_s3_identity_action_select.sql", [start, start + 256]
        )
        _execute_sql(con, schema, "106_s3_identity_action_batch.sql")
    _execute_sql(con, schema, "106_s3_identity_action_cleanup.sql")


def _run_sql_transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    filenames: tuple[str, ...],
) -> None:
    """Execute one ordered SQL stage with its existing conditional behavior."""
    for filename in filenames:
        logger.info("Transforming %s", filename)
        started_at = perf_counter()
        if filename == "40_condition_evaluation.sql":
            materialize_account_organization_context(con, schema)
        if filename == "60_conversion_policy_routes.sql":
            materialize_identity_action_routes(con, schema)
        if filename == "61_native_policy_evaluation.sql":
            materialize_principal_programs(con, schema)
            materialize_resource_programs(con, schema)
        if filename == "62_native_conversion_handoff.sql":
            materialize_conversion_headers(con, schema)
        if filename == "106_s3_object_permission_requests.sql":
            materialize_s3_identity_actions(con, schema)
        if filename == "106_conversion_s3_partitions.sql":
            materialize_s3_principal_inputs(con, schema)
            materialize_s3_partitions(con, schema)
        else:
            _execute_sql(con, schema, filename)
        if filename == "60_conversion_policy_routes.sql":
            materialize_identity_candidate_routes(con, schema)
        logger.info(
            "Transformed %s in %.2fs",
            filename,
            perf_counter() - started_at,
        )


def normalize_policies(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Normalize policies for every later evaluation path."""
    _run_sql_transforms(con, schema, POLICY_NORMALIZATION_TRANSFORMS)


def build_permission_requests(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Build native authorization and specialized direct-source inputs."""
    _run_sql_transforms(con, schema, PERMISSION_REQUEST_TRANSFORMS)


def build_service_inputs(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Build service-specific conversion data after authorization inputs."""
    _run_sql_transforms(con, schema, SERVICE_INPUT_TRANSFORMS)


def finalize_conversion_lookups(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Create indexes used by selective conversion-time lookups."""
    _run_sql_transforms(con, schema, LOOKUP_FINALIZATION_TRANSFORMS)


def transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str = "aws",
    *,
    batch_targets: int = 500,
) -> None:
    """Build conversion lookup data through four explicit preprocessing stages."""
    try:
        create_permission_catalogs(con, schema)

        logger.info("Transform stage: policy normalization")
        normalize_policies(con, schema)

        logger.info("Transform stage: permission requests")
        build_permission_requests(con, schema)

        logger.info("Transform stage: service conversion inputs")
        build_service_inputs(con, schema)

        logger.info("Transform stage: lookup finalization")
        finalize_conversion_lookups(con, schema)
    except duckdb.Error as error:
        # OpenHound 0.4 catches DuckDB errors and otherwise reports partial output
        # as success. Cross that boundary with an exception it does not swallow.
        raise RuntimeError(
            "AWS preprocessing failed; check the collected input, database permissions and available memory"
        ) from error
