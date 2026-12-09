import os
from pathlib import Path

import duckdb
import pytest

from openhound_aws.preproc_compat import configure_preprocessing_memory


@pytest.mark.parametrize(
    "gib, quota, expected", [(4, 2, ("1.5 GiB", 2)), (64, 8, ("31.5 GiB", 8))]
)
def test_preprocessing_scales_to_container_and_preserves_caller_limits(
    monkeypatch, gib, quota, expected
):
    def read_text(path, *args, **kwargs):
        values = {
            "/proc/meminfo": "MemAvailable:       134217728 kB\n",
            "/proc/self/cgroup": "0::/\n",
            "/sys/fs/cgroup/memory.max": str(gib * 1024**3),
            "/sys/fs/cgroup/memory.current": str(1024**3),
            "/sys/fs/cgroup/cpu.max": f"{quota * 100000} 100000",
        }
        if str(path) not in values:
            raise FileNotFoundError(path)
        return values[str(path)]

    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(
        os, "sched_getaffinity", lambda _: set(range(64)), raising=False
    )
    with duckdb.connect(config={"memory_limit": "100GB", "threads": 8}) as con:
        configure_preprocessing_memory(con)
        assert (
            con.execute(
                "SELECT current_setting('memory_limit'), current_setting('threads')"
            ).fetchone()
            == expected
        )
    with duckdb.connect(config={"memory_limit": "512MB", "threads": 1}) as con:
        configure_preprocessing_memory(con)
        assert con.execute(
            "SELECT current_setting('memory_limit'), current_setting('threads')"
        ).fetchone() == ("488.2 MiB", 1)


def test_enclosing_container_limits_and_legacy_cgroups(monkeypatch):
    values = {
        "/proc/meminfo": "MemAvailable: 33554432 kB",
        "/proc/self/cgroup": "0::/parent/worker",
        "/sys/fs/cgroup/parent/memory.max": str(4 * 1024**3),
        "/sys/fs/cgroup/parent/memory.current": str(1024**3),
        "/sys/fs/cgroup/parent/cpu.max": "100000 100000",
        "/sys/fs/cgroup/parent/worker/memory.max": "max",
        "/sys/fs/cgroup/parent/worker/cpu.max": "max 100000",
    }

    def read_text(path, *args, **kwargs):
        if str(path) not in values:
            raise FileNotFoundError(path)
        return values[str(path)]

    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(
        os, "sched_getaffinity", lambda _: set(range(64)), raising=False
    )
    with duckdb.connect(config={"memory_limit": "8GB", "threads": 8}) as con:
        configure_preprocessing_memory(con)
        assert con.execute(
            "SELECT current_setting('memory_limit'), current_setting('threads')"
        ).fetchone() == ("1.5 GiB", 1)
    values.clear()
    values.update(
        {
            "/proc/meminfo": "MemAvailable: 33554432 kB",
            "/proc/self/cgroup": "4:memory:/worker\n3:cpu:/worker",
            "/sys/fs/cgroup/memory/worker/memory.limit_in_bytes": str(4 * 1024**3),
            "/sys/fs/cgroup/memory/worker/memory.usage_in_bytes": str(1024**3),
            "/sys/fs/cgroup/cpu/worker/cpu.cfs_quota_us": "100000",
            "/sys/fs/cgroup/cpu/worker/cpu.cfs_period_us": "100000",
        }
    )
    with duckdb.connect(config={"memory_limit": "8GB", "threads": 8}) as con:
        configure_preprocessing_memory(con)
        assert con.execute(
            "SELECT current_setting('memory_limit'), current_setting('threads')"
        ).fetchone() == ("1.5 GiB", 1)


@pytest.mark.parametrize("legacy", [False, True])
def test_clean_container_cache_is_available_for_preprocessing(monkeypatch, legacy):
    root = "/sys/fs/cgroup/memory" if legacy else "/sys/fs/cgroup"
    values = {
        "/proc/meminfo": "MemAvailable: 33554432 kB",
        "/proc/self/cgroup": "4:memory:/" if legacy else "0::/",
        f"{root}/{'memory.limit_in_bytes' if legacy else 'memory.max'}": str(
            6 * 1024**3
        ),
        f"{root}/{'memory.usage_in_bytes' if legacy else 'memory.current'}": str(
            6 * 1024**3 - 65536
        ),
        f"{root}/memory.stat": (
            f"{'total_inactive_file' if legacy else 'inactive_file'} {5 * 1024**3}\n"
            f"{'total_dirty' if legacy else 'file_dirty'} {1024**3}\n"
            f"{'total_writeback' if legacy else 'file_writeback'} 0\n"
        ),
    }

    def read_text(path, *args, **kwargs):
        if str(path) not in values:
            raise FileNotFoundError(path)
        return values[str(path)]

    monkeypatch.setattr(Path, "read_text", read_text)
    with duckdb.connect(config={"memory_limit": "8GB", "threads": 1}) as con:
        configure_preprocessing_memory(con)
        # Four GiB of clean inactive cache plus 64 KiB free, with half reserved.
        assert con.execute("SELECT current_setting('memory_limit')").fetchone() == (
            "2.0 GiB",
        )
    with duckdb.connect(config={"memory_limit": "512MB", "threads": 1}) as con:
        configure_preprocessing_memory(con)
        assert con.execute("SELECT current_setting('memory_limit')").fetchone() == (
            "488.2 MiB",
        )


@pytest.mark.parametrize(
    "available,expected", [(4_000_000_000, 1), (64_000_000_000, 8)]
)
def test_nested_file_jobs_share_the_process_memory_budget(
    monkeypatch, available, expected
):
    from dlt.common.configuration import resolve_configuration
    from dlt.load.configuration import LoaderConfiguration

    from openhound_aws import preproc_compat

    monkeypatch.setattr(preproc_compat, "_available_resources", lambda: (available, 16))
    preproc_compat.configure_file_buffers()
    resolved = resolve_configuration(
        LoaderConfiguration(workers=20), sections=("load",), accept_partial=True
    )
    assert resolved.workers == expected


def test_convert_configures_the_shared_pool_before_graph_queries(tmp_path, monkeypatch):
    from openhound.core.convert import Converter

    from openhound_aws import main, preproc_compat, source

    lookup_file = tmp_path / "lookup.duckdb"
    with duckdb.connect(str(lookup_file)) as con:
        con.execute("CREATE TABLE seed (value INTEGER)")
    connect = duckdb.connect

    def controlled_connect(*args, **kwargs):
        kwargs["config"] = {"memory_limit": "10GB", "threads": 8}
        return connect(*args, **kwargs)

    monkeypatch.setattr(duckdb, "connect", controlled_connect)
    monkeypatch.setattr(
        preproc_compat, "_available_resources", lambda: (4_000_000_000, 2)
    )
    monkeypatch.setattr(source, "source", lambda: object())
    sentinel = object()

    def run(converter, *args, **kwargs):
        settings = converter.lookup.client.execute(
            "SELECT current_setting('memory_limit'), current_setting('threads')"
        ).fetchone()
        converter.lookup.client.close()
        assert settings == ("1.8 GiB", 2)
        return sentinel

    monkeypatch.setattr(Converter, "run", run)
    assert (
        main.app.converter(
            input_path=tmp_path,
            output_path=tmp_path / "output",
            lookup_file=lookup_file,
        )
        is sentinel
    )


@pytest.mark.skipif(not hasattr(os, "sysconf"), reason="POSIX sysconf fallback")
def test_host_memory_falls_back_when_available_pages_are_unsupported(monkeypatch):
    # macOS has SC_PHYS_PAGES but not the Linux-only SC_AVPHYS_PAGES.
    from openhound_aws import preproc_compat

    values = {"SC_PHYS_PAGES": 4 * 1024**2, "SC_PAGE_SIZE": 4096}

    def sysconf(name):
        if name not in values:
            raise ValueError("unrecognized configuration name")
        return values[name]

    monkeypatch.setattr(preproc_compat.sys, "platform", "darwin")
    monkeypatch.setattr(preproc_compat.os, "sysconf", sysconf)
    assert preproc_compat._host_available_memory() == 8 * 1024**3


def test_available_resources_reports_positive_memory_on_this_host():
    from openhound_aws.preproc_compat import _available_resources

    available, cores = _available_resources()
    assert available > 0 and cores > 0
