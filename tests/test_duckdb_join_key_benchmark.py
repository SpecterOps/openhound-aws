import importlib.util
import sys
from pathlib import Path


BENCHMARK_PATH = (
    Path(__file__).parents[1] / "scripts" / "benchmark_duckdb_join_keys.py"
)
BENCHMARK_SPEC = importlib.util.spec_from_file_location(
    "benchmark_duckdb_join_keys",
    BENCHMARK_PATH,
)
assert BENCHMARK_SPEC is not None
assert BENCHMARK_SPEC.loader is not None
benchmark_module = importlib.util.module_from_spec(BENCHMARK_SPEC)
sys.modules[BENCHMARK_SPEC.name] = benchmark_module
BENCHMARK_SPEC.loader.exec_module(benchmark_module)


def test_join_key_benchmark_compares_equivalent_join_cardinality() -> None:
    result = benchmark_module.benchmark_join_keys(
        rows_per_table=1_000,
        repeats=2,
        threads=1,
    )

    assert result.rows_per_table == 1_000
    assert result.average_arn_length > result.average_short_key_length
    assert [measurement.name for measurement in result.measurements] == [
        "integer ID",
        "short string ID",
        "ARN",
    ]
    assert all(
        measurement.matched_rows == result.rows_per_table
        for measurement in result.measurements
    )
    assert all(
        len(measurement.elapsed_seconds) == 2
        for measurement in result.measurements
    )
