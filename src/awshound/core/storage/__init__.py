"""DuckDB-backed storage for collected AWS data.

This package houses the schema and ingest layer that turns collector
output (dicts) into rows in a DuckDB file. It is additive in this PR
phase — the existing :class:`~awshound.core.models.account_data.AccountDataStore`
continues to function as today; subsequent steps wire it on top of the
DuckDB store.
"""

from __future__ import annotations

from awshound.core.storage.schema import CURRENT_SCHEMA_VERSION, apply_schema
from awshound.core.storage.store import Store, open_store

__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "Store",
    "apply_schema",
    "open_store",
]
