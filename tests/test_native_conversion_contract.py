import duckdb
from openhound_aws.native_policy_evaluator import NO_PROGRAM

from openhound_aws.transforms import SQL_TRANSFORMS_PATH


def test_native_sql_contract_matches_rust_constants() -> None:
    con = duckdb.connect()
    con.execute(
        SQL_TRANSFORMS_PATH.joinpath("10_policy_macros.sql").read_text(
            encoding="utf-8"
        )
    )

    assert con.execute(
        """SELECT
            native_no_program_id(),
            typeof(native_no_program_id()),
            native_resource_partition_size()"""
    ).fetchone() == (NO_PROGRAM, "UINTEGER", 512)


def test_native_handoff_sql_uses_named_contract_values() -> None:
    sql = "\n".join(
        SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")
        for filename in (
            "61_native_policy_evaluation.sql",
            "62_native_conversion_handoff.sql",
        )
    )

    assert "4294967295" not in sql
    assert "native_no_program_id()" in sql
    assert "native_resource_partition_size()" in sql
