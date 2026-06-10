"""Preprocessing transformer hook.

The heavy lifting lives in :mod:`openhound_aws.engine`: it rebuilds the
awshound collector payloads from the loaded raw tables, runs the vendored
awshound engine (IAM policy-evaluation library, node parsers, edge
processors, meta-edge consolidation), and materializes the resulting graph
as the ``graph_nodes`` / ``graph_edges`` tables consumed by convert.
"""

import duckdb

from openhound_aws.engine import run_engine


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Run the awshound graph engine over the collected AWS data."""
    run_engine(con, schema=schema)
