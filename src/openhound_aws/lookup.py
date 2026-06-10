"""Lookup helpers over the preprocessed DuckDB.

Convert no longer needs a lookup — the graph is fully precomputed by the
awshound engine during preprocess — so this manager is not registered on
``@app.convert``. It remains as a convenience for inspecting the lookup
database (raw collected tables plus the mirrored ``graph_nodes`` /
``graph_edges`` engine output).
"""

from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager


class AWSLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "aws"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client

    def node_count(self) -> int:
        result = self._find_single_object(
            f"SELECT COUNT(*) FROM {self.schema}.graph_nodes"
        )
        return int(result) if result is not None else 0

    def edge_count(self) -> int:
        result = self._find_single_object(
            f"SELECT COUNT(*) FROM {self.schema}.graph_edges"
        )
        return int(result) if result is not None else 0

    def nodes_of_kind(self, kind: str) -> list:
        return self._find_all_objects(
            f"""SELECT id
            FROM {self.schema}.graph_nodes
            WHERE list_contains(CAST(kinds AS VARCHAR[]), ?)""",
            [kind],
        )
