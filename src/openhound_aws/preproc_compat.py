import os
import sys
from collections.abc import Iterable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import dlt
import duckdb

# OpenHound ships without py.typed; exempt only these imports.
import openhound.core.preproc as core_preproc  # type: ignore[import-untyped]
from dlt.extract import DltResource
from dlt.sources.filesystem import filesystem, read_jsonl
from openhound.core.preproc import PreProcessor  # type: ignore[import-untyped]
from openhound.sources.resource_files.source import (  # type: ignore[import-untyped]
    FileType,
)
from openhound.sources.resource_files.source import (  # type: ignore[import-untyped]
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
    available, _ = _available_resources()
    rows_per_page = max(1, min(64, available // 4_000_000_000))
    for resource, path in resources.items():
        if file_type == FileType.JSONL:
            # One AWS row may itself contain 50,000 KMS grants. The framework's
            # default 1,000-row page is not a safe bound for nested inventories.
            reader = (
                filesystem(bucket_url=str(root / path), file_glob=glob)
                | read_jsonl(chunksize=rows_per_page)
            ).with_name(resource)
        else:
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


def _read_resource_file(path: Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _host_available_memory() -> int:
    """Return the host's available physical memory in bytes.

    ``SC_AVPHYS_PAGES`` exists only on Linux, where ``/proc/meminfo`` refines it
    below. macOS reports only total memory through ``sysconf``, so half of it is
    used to leave headroom for other processes. Windows has no ``sysconf``.
    """
    if sys.platform == "win32":
        import ctypes

        class _MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _MemoryStatus()
        status.dwLength = ctypes.sizeof(_MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullAvailPhys)
    else:
        try:
            return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        except (ValueError, OSError):
            pass
        try:
            return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 2
        except (ValueError, OSError):
            pass
    # Unknown platform: assume a conservative 1 GiB budget rather than fail.
    return 1 << 30


def _available_resources() -> tuple[int, int]:
    """Use host headroom constrained by Linux cgroup ancestors and CPU affinity."""
    available = _host_available_memory()
    for line in _read_resource_file(Path("/proc/meminfo")).splitlines():
        if line.startswith("MemAvailable:"):
            available = int(line.split()[1]) * 1024
    cores = (
        len(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else (os.cpu_count() or 1)
    )
    groups = _read_resource_file(Path("/proc/self/cgroup")).splitlines()
    for group in groups:
        _, controllers, relative = group.split(":", 2)
        if not controllers:
            roots = [(Path("/sys/fs/cgroup"), relative, True)]
        else:
            roots = [
                (Path("/sys/fs/cgroup") / controller, relative, False)
                for controller in controllers.split(",")
                if controller in {"memory", "cpu"}
            ]
        for root, relative_path, unified in roots:
            directory = root / relative_path.lstrip("/")
            # Namespace roots expose their limits directly; host mounts may expose
            # the process beneath several enclosing cgroups. Check both layouts.
            directories = [root]
            if ".." not in directory.parts:
                while directory != root:
                    directories.append(directory)
                    directory = directory.parent
            for directory in directories:
                limit = _read_resource_file(
                    directory / ("memory.max" if unified else "memory.limit_in_bytes")
                )
                used = _read_resource_file(
                    directory
                    / ("memory.current" if unified else "memory.usage_in_bytes")
                )
                if limit.isdigit() and used.isdigit():
                    # Inactive file pages are reclaimable, unlike Python/native
                    # allocations. Exclude dirty/writeback pages conservatively;
                    # spill and database I/O must not erase the next run's budget.
                    stats = {}
                    for line in _read_resource_file(
                        directory / "memory.stat"
                    ).splitlines():
                        key, value = line.split()
                        stats[key] = int(value)
                    prefix = "" if unified else "total_"
                    reclaimable = max(
                        0,
                        stats.get(prefix + "inactive_file", 0)
                        - stats.get("file_dirty" if unified else "total_dirty", 0)
                        - stats.get(
                            "file_writeback" if unified else "total_writeback", 0
                        ),
                    )
                    reclaimable = min(reclaimable, int(used))
                    available = min(
                        available, max(1, int(limit) - int(used) + reclaimable)
                    )
                quota = (
                    _read_resource_file(directory / "cpu.max").split()
                    if unified
                    else [
                        _read_resource_file(directory / "cpu.cfs_quota_us"),
                        _read_resource_file(directory / "cpu.cfs_period_us"),
                    ]
                )
                if (
                    len(quota) == 2
                    and all(value.isdigit() for value in quota)
                    and int(quota[1]) > 0
                ):
                    cores = min(cores, max(1, int(quota[0]) // int(quota[1])))
    return max(1, available), max(1, cores)


def configure_file_buffers() -> None:
    """Flush nested records promptly and rotate jobs by uncompressed size."""
    available, cores = _available_resources()
    # Destinations decode complete load jobs. Their default 20 concurrent jobs
    # can multiply a single quota-sized condition document beyond the reserve.
    dlt.config["load.workers"] = min(20, cores, max(1, available // 8_000_000_000))
    dlt.config["data_writer.buffer_max_items"] = 1
    dlt.config["data_writer.file_max_items"] = 10000
    dlt.config["data_writer.file_max_bytes"] = 32 * 1024**2
    dlt.config["data_writer.disable_compression"] = True


def configure_preprocessing_memory(con: duckdb.DuckDBPyConnection) -> None:
    """Spend half of effective available RAM; reserve the rest for Python/DLT."""
    available, cores = _available_resources()
    row = con.execute(
        "SELECT current_setting('memory_limit'), current_setting('threads')"
    ).fetchone()
    assert row is not None
    value, unit = row[0].split()
    units = {"bytes": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}
    budget = min(int(float(value) * units[unit]), available // 2)
    # Preserve tighter caller settings. Bound concurrent operator buffers at
    # small budgets, while allowing larger hosts to use their available cores.
    threads = min(int(row[1]), cores, max(1, budget // 256_000_000))
    if available // 2 < int(float(value) * units[unit]):
        con.execute(f"SET memory_limit = '{budget}B'")
    con.execute(f"SET threads = {threads}")
    con.execute("SET preserve_insertion_order = false")
    # Persistent DuckDB uses a database-specific .tmp directory beside the lookup.
    # Keep this spill safety net instead of sharing /tmp between collections.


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
            configure_file_buffers()
            preprocessor.output_file.parent.mkdir(parents=True, exist_ok=True)
            with duckdb.connect(str(preprocessor.output_file)) as con:
                configure_preprocessing_memory(con)
                # Source schemas inherit naming from the active destination.
                # Bind DuckDB before the framework constructs its reader, so a
                # previous conversion's direct naming cannot contaminate loading.
                preprocessor.pipeline.activate()
                return original_run(resources, filters)

        finally:
            core_preproc.resource_files = original_resource_files

    # Patch the preprocess.run method with our own custom run method
    preprocessor.run = run
