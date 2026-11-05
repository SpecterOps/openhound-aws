from collections.abc import Iterable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import dlt
import duckdb
import openhound.core.preproc as core_preproc
from dlt.extract import DltResource
from openhound.core.preproc import PreProcessor
from openhound.sources.resource_files.source import FileType
from openhound.sources.resource_files.source import (
    resource_files as core_resource_files,
)


def _rows_with_schema(reader: DltResource) -> Iterator[Any]:
    yield dlt.mark.materialize_table_schema()
    yield from reader


def _with_read_status_defaults(row: dict[str, Any]) -> dict[str, Any]:
    # Filesystem rows bypass model validation, and successful collection rows
    # omit these defaults. Restore them before loading the non-null columns.
    row.setdefault("collection_partial", False)
    row.setdefault("collection_errors", "[]")
    row.setdefault("unknown_attributes", [])
    return row


@dlt.source(name="aws_resource_files", max_table_nesting=0)
def _resource_files_with_schemas(
    root: Path,
    resources: dict[str, str],
    table_schemas: dict[str, dict[str, Any]],
    glob: str = "**/*.jsonl.gz",
    file_type: FileType = FileType.JSONL,
) -> Iterator[DltResource]:

    # Define the original filesystem reader as the source
    source = core_resource_files(root, resources, glob, file_type)
    for resource, path in resources.items():
        reader = source.resources[resource]
        if "CollectionPartial" in table_schemas[path]:
            reader.add_map(_with_read_status_defaults)
        # Now yield a new DLT resource, which combines the original
        # file-based reader and yields the table schema by default now as well
        yield dlt.resource(
            _rows_with_schema(reader),
            name=resource,
            columns=table_schemas[path],
        )


def configure_preprocessing_memory(con: duckdb.DuckDBPyConnection) -> None:
    """Leave room for DLT/native allocations and favor disk over parallel buffers."""
    # DuckDB reports its limit using binary units. Preserve any tighter caller
    # limit, including limits supplied by embedding applications and tests.
    row = con.execute("SELECT current_setting('memory_limit')").fetchone()
    assert row is not None
    value, unit = row[0].split()
    units = {"bytes": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}
    if float(value) * units[unit] > 256_000_000:
        con.execute("SET memory_limit = '256MB'")
    con.execute("SET threads = 1")
    con.execute("SET preserve_insertion_order = false")
    # Persistent DuckDB already uses a database-specific .tmp directory beside
    # the lookup file. Keep it instead of sharing /tmp between collections.


def materialize_empty_resource_schemas(
    preprocessor: PreProcessor,
    registered_resources: Iterable[DltResource],
) -> None:
    """Temporarily preserve registered DLT schemas during preprocessing."""

    # Generate the table schema based on the pydantic models defined by each
    # dlt resource
    table_schemas: dict[str, dict[str, Any]] = {
        resource.table_name: resource.columns
        for resource in registered_resources
        if isinstance(resource.table_name, str)
        and isinstance(resource.columns, dict)
        and resource.columns
    }

    # Register the original run method
    original_run = preprocessor.run

    # An alternative implementation of the OpenHounds preproc run method
    # https://github.com/SpecterOps/OpenHound/blob/main/src/openhound/core/preproc.py#L84
    def run(resources: dict[str, str], filters=None):

        # the original resource_files is a simple filesystem reader
        # that loads the collected (jsonl) resources from disk
        # https://github.com/SpecterOps/OpenHound/blob/main/src/openhound/sources/resource_files/source.py
        original_resource_files = core_preproc.resource_files

        # Create a new partial for the resource_files method with the added table_schemas
        # resource_files will be called later with the new schema added
        core_preproc.resource_files = partial(
            _resource_files_with_schemas,
            table_schemas=table_schemas,
        )
        try:
            # Run the preprocessor with using our modified _resource_files_with_schemas source
            # Keep one connection alive across ingestion and transformation so
            # DLT and the framework inherit the same bounded database settings.
            preprocessor.output_file.parent.mkdir(parents=True, exist_ok=True)
            with duckdb.connect(str(preprocessor.output_file)) as con:
                configure_preprocessing_memory(con)
                return original_run(resources, filters)

        finally:
            core_preproc.resource_files = original_resource_files

    # Patch the preprocess.run method with our own custom run method
    preprocessor.run = run
