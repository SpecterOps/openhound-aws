import gzip
import json
from importlib import import_module

import duckdb
from openhound.core.progress import Progress

from openhound_aws.main import PREPROC_RESOURCES, app

ACCOUNT_ID = "123456789012"
CONVERSION_LOOKUP_TABLES = {
    "external_role_trust_accounts",
    "native_conversion_account_headers",
    "native_conversion_requests",
    "native_conversion_resource_batches",
    "principal_constraint_inputs",
    "role_trusted_services",
    "s3_object_inventory",
    "s3_object_permission_requests",
    "s3_permission_candidates",
}
EMPTY_LOOKUP_INDEXES = {
    "principal_constraint_inputs_principal_arn_idx",
    "role_trusted_services_account_id_idx",
}


def test_preprocessing_inputs_have_registered_dlt_schemas() -> None:
    import_module("openhound_aws.source")
    schema_tables = {
        resource.table_name
        for resource in app.dlt_resources
        if resource.columns
    }

    assert set(PREPROC_RESOURCES.values()) <= schema_tables


def test_sparse_account_preprocessing_materializes_empty_tables(
    tmp_path,
    monkeypatch,
) -> None:
    import_module("openhound_aws.source")
    input_path = tmp_path / "input"
    accounts_path = input_path / "accounts"
    accounts_path.mkdir(parents=True)
    with gzip.open(accounts_path / "accounts.jsonl.gz", "wt") as output:
        output.write(json.dumps({"account_id": ACCOUNT_ID}) + "\n")

    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    lookup_path = tmp_path / "lookup.duckdb"
    assert app.preprocessor is not None
    app.preprocessor(
        input_path=input_path,
        output_file=lookup_path,
        progress=Progress.tqdm,
    )
    app.preprocessor(
        input_path=input_path,
        output_file=lookup_path,
        progress=Progress.tqdm,
    )

    con = duckdb.connect(str(lookup_path), read_only=True)
    tables = {
        row[0]
        for row in con.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'aws'
              AND table_type = 'BASE TABLE'
            """
        ).fetchall()
    }
    expected_raw_tables = set(PREPROC_RESOURCES)

    assert expected_raw_tables <= tables
    assert CONVERSION_LOOKUP_TABLES <= tables
    assert not {
        "native_identity_permissions",
        "native_permission_requests",
        "native_principal_programs",
        "native_organization_programs",
        "native_resource_programs",
        "identity_candidate_routes",
        "identity_route_actions",
        "identity_route_principals",
        "identity_route_resources",
        "permission_lookup_actions",
        "permission_lookup_facts",
        "permission_lookup_metadata",
        "permission_lookup_principals",
        "permission_lookup_resources",
        "permission_resource_bundles",
        "principal_evaluation_permissions",
        "principal_permission_edges",
        "s3_identity_fast_permissions",
    } & tables
    assert not {table for table in tables if table.endswith("_unordered")}
    assert con.execute("SELECT count(*) FROM aws.accounts").fetchone() == (1,)
    for table in expected_raw_tables - {"accounts"}:
        assert con.execute(f"SELECT count(*) FROM aws.{table}").fetchone() == (0,)
    for table in CONVERSION_LOOKUP_TABLES - {"native_conversion_resource_batches"}:
        assert con.execute(f"SELECT count(*) FROM aws.{table}").fetchone() == (0,)
    assert con.execute(
        "SELECT count(*) FROM aws.native_conversion_resource_batches"
    ).fetchone() == (1,)
    indexes = {
        row[0]
        for row in con.execute(
            """
            SELECT index_name
            FROM duckdb_indexes()
            WHERE schema_name = 'aws'
            """
        ).fetchall()
    }
    assert EMPTY_LOOKUP_INDEXES <= indexes
