"""DuckDB-backed AccountDataStore: public API preserved, queries go to DuckDB.

This module hosts :class:`AccountDataStore`, the central data container for
AWSHound's graph build pipeline. Its public surface — every ``add_*``, every
``get_*``, every dict-like dunder, the permissions cache, the SCP/RCP helpers
— matches the legacy in-memory implementation. Internally, all collector
data is denormalised into a :class:`~awshound.core.storage.store.Store` (DuckDB)
on ingest and queried back via indexed SQL on read.

Iterator variants (``iter_*``) are added alongside the existing list-returning
methods so the per-account worker model in later refactor steps can stream
rows rather than materialising entire org-wide lists.
"""

from __future__ import annotations

import hashlib as _hashlib
import json
import logging
import re
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast

from awshound.core.evaluation.policy_variables import PolicyVariableContext, normalize_tags
from awshound.core.models._account_data_services import ServiceDataMixin
from awshound.core.models._queries import federation as _fed_queries
from awshound.core.models._queries import iam as _iam_queries
from awshound.core.models._queries import organizations as _org_queries

# ``awshound.core.evaluation.policy_evaluator`` imports :class:`AccountDataStore`
# from this module; we lazily import ``get_shared_expander`` inside the methods
# that need it to keep the import graph acyclic.
from awshound.core.models.types import (
    AuthDetailsData,
    OrganizationsData,
)
from awshound.core.storage import Store, open_store

if TYPE_CHECKING:
    from awshound.core.evaluation.compressed_permissions import CompressedPermissions

logger = logging.getLogger(__name__)


class EntityType(Enum):
    """IAM principal entity type (replaces iam-ape's enum)."""

    user = "User"
    group = "Group"
    role = "Role"


class EntityNotFoundException(Exception):
    """Raised when a principal ARN is not present in the loaded data."""

    def __init__(self, arn: str) -> None:
        super().__init__(f"Entity not found in authorization details: {arn}")


@dataclass(slots=True)
class _AccountBundle:
    """Per-account bulk-loaded slices used by the permissions warm path.

    Loaded once per account in ~5 SELECTs (see ``_load_account_bundle``)
    instead of ~5 SELECTs per principal. Consumers (``_compute_principal_key``,
    ``_build_minimal_auth_details``, ``_compute_group_inputs``) read from
    these in-memory dicts instead of hitting DuckDB, eliminating the
    ``_db_lock`` contention that the profile flagged as 58% of CPU.
    """

    account_id: str
    principals: dict  # arn -> (entity_type, decoded_blob)
    managed_by_principal: dict  # principal_arn -> [policy_arn, ...]
    boundary_by_principal: dict  # principal_arn -> boundary_policy_arn
    groups_by_user: dict  # user_arn -> [group_arn, ...]
    policy_blobs: dict  # policy_arn -> decoded blob

_ARN_ACCOUNT_RE = re.compile(r"arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):")
_LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
_AWS_MANAGED_POLICY_PREFIXES = ("arn:aws:iam::aws:", "arn:aws-cn:iam::aws:", "arn:aws-us-gov:iam::aws:")
_IAM_ARN_PARTITION_RE = re.compile(r"arn:aws[^:]*:iam::\d{12}:")

# Streaming fetch size for iterator variants. Tuned for "big enough to amortize
# Python<->DuckDB hops, small enough to bound resident memory".
_FETCH_BATCH = 10_000


def _policy_document_hash(document: dict[str, Any]) -> bytes:
    """SHA-256 of a policy document's canonical (normalized) form. Used for the
    per-principal fingerprint cache; only intra-run determinism is required."""
    from awshound.core.evaluation.iam_policy.normalize import normalize_policy

    canonical = json.dumps(
        normalize_policy(document), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return _hashlib.sha256(canonical).digest()


def _default_policy_version(policy_obj: dict[str, Any]) -> dict[str, Any] | None:
    """The default-version document of a managed-policy GAAD blob, or ``None``."""
    for version in policy_obj.get("PolicyVersionList", []):
        if version.get("IsDefaultVersion"):
            document = version.get("Document")
            return document if isinstance(document, dict) else None
    return None


def _managed_policy_hash(policy_obj: dict[str, Any]) -> bytes:
    """SHA-256 of a managed policy's default-version document (or ``b""``)."""
    document = _default_policy_version(policy_obj)
    return _policy_document_hash(document) if document is not None else b""


def _arn_to_entity_type(arn: str) -> EntityType:
    """Map an IAM principal ARN to its iam-ape EntityType."""
    if ":user/" in arn:
        return EntityType.user
    elif ":role/" in arn:
        return EntityType.role
    elif ":group/" in arn:
        return EntityType.group
    else:
        raise ValueError(f"Cannot determine entity type for ARN: {arn}")


class AccountDataStore(ServiceDataMixin):
    """Dictionary-like container mapping AWS account IDs to GAAD data.

    Public surface matches the legacy in-memory implementation; storage is
    backed by an embedded DuckDB :class:`~awshound.core.storage.store.Store`.

    Usage::

        store = AccountDataStore()
        store.add_from_auth_details(gaad_data)  # auto-extracts account ID

        # Or with explicit account ID
        store["123456789012"] = gaad_data

        # Query across all accounts
        all_user_arns = store.get_user_arns()

        # Query specific account
        account_user_arns = store.get_user_arns("123456789012")
    """

    def __init__(
        self,
        *,
        store: Store | None = None,
        db_path: str | Path | None = None,
    ) -> None:
        """Initialize an account data store.

        Args:
            store: Optional existing :class:`Store` to wrap. Caller retains
                ownership; the wrapper will not close it on teardown.
            db_path: Optional DuckDB file path. If provided (and ``store`` is
                not), opens a persistent store at that path.

        The per-principal permissions cache is built against the full IAM
        action catalog — wildcard policies (``Allow Action: *`` /
        ``<svc>:*``) fan out to every action so no legitimate edge is
        silently dropped.

        With neither ``store`` nor ``db_path`` provided, an in-memory DuckDB
        is created.
        """
        if store is not None:
            self._store: Store = store
            self._owns_store = False
        else:
            target: str | Path = db_path if db_path is not None else ":memory:"
            self._store = open_store(target)
            self._owns_store = True

        # Fingerprint-deduplicated permissions cache:
        # principals with identical iam-ape inputs share a single cached
        # PermissionsContainer. _principal_to_input_key maps each principal to
        # its fingerprint; _permissions_by_input_key holds the deduplicated
        # cache. _group_inputs_cache memoises per-group policy contributions
        # (managed ARNs + inline hashes) so a group shared by N users is read
        # and hashed once. See _compute_principal_key.
        self._principal_to_input_key: dict[str, tuple] = {}
        # Stores CompressedPermissions (Statement-bundled form), NOT the raw
        # iam-ape PermissionsContainer. The raw container is created during
        # get_permissions(), passed through compress(), then dropped — only
        # the compact form persists. Drops per-fingerprint memory ~10-100x
        # depending on policy complexity.
        self._permissions_by_input_key: dict[tuple, CompressedPermissions] = {}
        self._group_inputs_cache: dict[str, tuple] = {}
        # Per-fingerprint sentinels coordinate concurrent warm-cache calls.
        # First thread to claim a key does the iam-ape evaluation; siblings
        # wait on the Event and then read the cache. Prevents N parallel
        # calls of evaluator.evaluate() for the same fingerprint.
        self._in_flight_keys: dict[tuple, threading.Event] = {}
        self._in_flight_lock = threading.Lock()
        # Cache-hit instrumentation. Three counters, incremented under the
        # GIL (int += int is atomic in CPython, no extra locking needed).
        #   principal_hit   = principal already mapped + key cached (fast path)
        #   fingerprint_hit = key already evaluated by another principal
        #                     sharing the fingerprint (Option B dedup payoff)
        #   miss            = iam-ape evaluation actually ran
        self._cache_stats: dict[str, int] = {
            "principal_hit": 0,
            "fingerprint_hit": 0,
            "miss": 0,
        }
        # Per-account bulk-loaded data slices. Loaded once per account on
        # first principal access, evicted by clear_permissions_cache(account_id).
        # Replaces ~7000 per-principal SELECTs per account with ~5 bulk SELECTs.
        self._account_bundles: dict[str, _AccountBundle] = {}
        self._account_bundles_lock = threading.Lock()
        # Shared ARN universe int index — assigns each known ARN a stable
        # small integer for the lifetime of the store. Used by F3's bitmap
        # match-sets so a Statement can store ``BitMap({3, 4, 5})`` instead
        # of ``frozenset({"arn:...", "arn:...", "arn:..."})``. Lazy-built on
        # first access via build_arn_index().
        self._arn_to_int_index: dict[str, int] | None = None
        self._int_to_arn_index: list[str] | None = None
        self._arn_universe_cache: frozenset[str] | None = None
        self._arn_index_lock = threading.Lock()
        # Pattern → BitMap memoisation. Many statements across fingerprints
        # share the same resource pattern (e.g. ``arn:aws:iam::*:role/*``).
        # Without this cache, compress() re-scans the entire ARN universe
        # for each occurrence — was a major regression after F3. Bounded by
        # unique patterns across the whole build.
        self._pattern_bitmap_cache: dict[str, Any] = {}
        self._pattern_bitmap_lock = threading.Lock()
        self._policy_source_version_cache: dict[str, dict[str, str | None]] = {}
        # Per-account pre-expanded SCP container. iam-ape's
        # ``PolicyExpander.expand_policies`` is the per-evaluator hot spot; we
        # cache its output for each account's SCP set so the per-principal
        # evaluator path can patch it in without re-expanding.
        self._scp_expanded_cache: dict[str, Any] = {}
        # PolicyVariableContext is a pure function of (principal_arn,
        # resource_arn) — the action parameter is unused in the body —
        # and each call costs two DB lookups (get_principal_metadata +
        # get_resource_metadata). Edge enumeration queries the same
        # (principal, resource) pair across many actions, so caching by
        # the (principal_arn, resource_arn) key collapses N calls into
        # one. Bounded by the ARN universe; no eviction needed under
        # the snapshot model (ingest, then query).
        self._policy_var_context_cache: dict[
            tuple[str, str], PolicyVariableContext
        ] = {}
        # Per-ARN metadata caches. get_principal_metadata,
        # _get_policy_metadata, _get_s3_resource_metadata, and the
        # ec2-instance fallback are each a separate DB query; the same
        # ARN gets queried many times during graph build (every edge
        # processor that touches it). Cache at the ARN level so all
        # query paths through get_resource_metadata share results.
        # Negative results (None) are cached too.
        _MISSING = object()
        self._missing_sentinel = _MISSING
        self._principal_metadata_cache: dict[str, Any] = {}
        self._resource_metadata_cache: dict[str, Any] = {}
        # Whole-table snapshot of principal blobs, loaded once in a single scan
        # the first time any principal/resource metadata is requested. DuckDB
        # does a full SEQ_SCAN for `WHERE arn = ?` (it doesn't use the PK index
        # for point lookups), so the per-ARN query path is O(n^2) during graph
        # build — ~30k lookups each scanning the whole principal table. The
        # snapshot turns every lookup, including negative ones for resource ARNs
        # that aren't principals, into a dict hit. ``None`` until first use.
        self._principal_blob_snapshot: dict[str, str] | None = None
        # Per-(entity_type, account_id) ARN list cache. Edge processors
        # iterate principals and resources via these getters on every
        # invocation; each call was a fresh DuckDB query. The set is
        # static once ingest completes (snapshot model).
        self._entity_arns_cache: dict[tuple[str, str | None], list[str]] = {}
        # In-house IAM policy engine state (replaces iam-ape). The engine and
        # its caches are lazy so importing this module stays cheap.
        self._iam_engine: Any = None
        self._policy_compile_cache: dict[tuple[str, str], Any] = {}
        self._scp_compiled_cache: dict[str, list[Any]] = {}
        # Per-account ordered SCP/RCP levels (root -> OU -> account) for
        # hierarchy intersection; falls back to a single flattened level
        # without org data.
        self._scp_levels_cache: dict[str, list[list[Any]]] = {}
        self._rcp_levels_cache: dict[str, list[list[Any]]] = {}
        # Per-account service data cache. _build_s3_context iterates the
        # store TWICE and calls get_s3_data per account each time;
        # other infrastructure also reads these multiple times per
        # worker. Each entry is a full service-data dict; bounded by
        # service-count * account-count.
        self._service_data_cache: dict[tuple[str, str], Any] = {}
        # __getitem__(account_id) rebuilds the full GAAD dict from
        # DuckDB rows + JSON parses each policy doc — ~5ms per account.
        # Many structural edge processors call it per worker entry, so
        # the same account_id reconstruction fires 9-10x without a
        # cache. Per-account dict is sizeable (MB-scale on big
        # accounts) but bounded by account count.
        self._gaad_cache: dict[str, AuthDetailsData] = {}
        self._cache_lock = threading.RLock()
        # DuckDB's single Python connection is not safe for concurrent
        # execute+fetch. Per-thread cursors via ``connection.cursor()`` *would*
        # work but each `cursor()` call returns a transactional handle that
        # can deadlock when there are concurrent writes from the same logical
        # transaction. A single connection-level RLock is the simplest
        # correctness primitive.
        self._db_lock = threading.RLock()
        self._organization_data: OrganizationsData | None = None
        self._scp_policies_by_account: dict[str, list[dict[str, Any]]] = {}
        self._rcp_policies_by_account: dict[str, list[dict[str, Any]]] = {}

        # In-memory mirror of the set of accounts marked complete in
        # collection_status for service='iam'. Populated once at __init__,
        # maintained as ingest / clear_account mutate the store. Replaces
        # the per-call SELECT in _account_exists (was 9300+s inclusive in
        # the warmup phase on a 500-account workload). Worker processes
        # opening a read-only AccountDataStore against a populated DB get
        # the set built once and never see a DB query for membership.
        self._known_existing_accounts: set[str] = {
            row[0]
            for row in self._fetchall(
                "SELECT DISTINCT account_id FROM collection_status WHERE service = 'iam'"
            )
        }
        # NOTE: GAAD eager-load at __init__ was tried and regressed
        # badly — every worker process paid the full N-account
        # reconstruction at every store init, doubling memory and
        # adding ~20s of wall-clock on a 10-account workload because
        # workers re-init the store across phases. Caching now happens
        # lazily in ``__getitem__`` (first access per worker) and
        # eagerly in ``__setitem__`` (when the parent process ingests
        # data). Workers only pay reconstruction for accounts they
        # actually touch.

    # -------------------------------------------------------------------------
    # Internal SQL helpers
    # -------------------------------------------------------------------------

    @property
    def _con(self) -> Any:
        """Shortcut for the underlying DuckDB connection."""
        return self._store.connection

    def _fetchall(self, sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
        """Run a SELECT and return all rows as tuples (thread-safe)."""
        with self._db_lock:
            cur = self._con.execute(sql, params or [])
            return cast(list[tuple[Any, ...]], cur.fetchall())

    def _fetchone(self, sql: str, params: list[Any] | None = None) -> tuple[Any, ...] | None:
        """Run a SELECT and return the first row, or None (thread-safe)."""
        with self._db_lock:
            cur = self._con.execute(sql, params or [])
            return cast("tuple[Any, ...] | None", cur.fetchone())

    def _execute(self, sql: str, params: list[Any] | None = None) -> None:
        """Run a non-returning statement (thread-safe)."""
        with self._db_lock:
            self._con.execute(sql, params or [])

    def _stream(self, sql: str, params: list[Any] | None = None) -> Iterator[tuple[Any, ...]]:
        """Run a SELECT and yield rows in fixed-size batches.

        Holds the DB lock for the lifetime of the iterator; callers that want
        to interleave other DB work must materialise the iterator first.
        """
        with self._db_lock:
            cur = self._con.execute(sql, params or [])
            while True:
                batch = cur.fetchmany(_FETCH_BATCH)
                if not batch:
                    return
                yield from batch

    def _account_exists(self, account_id: str) -> bool:
        """Return True if the account has had an IAM ingest (even if empty).

        The authoritative marker is a row in ``collection_status`` with service
        ``iam``. We mirror that set in :attr:`_known_existing_accounts` at init
        time and keep it consistent through ``__setitem__`` / ``clear_account``,
        so this check is O(1) without a DB roundtrip.
        """
        return account_id in self._known_existing_accounts

    def _require_account(self, account_id: str) -> None:
        """Raise ``KeyError`` if *account_id* has not been ingested."""
        if not self._account_exists(account_id):
            raise KeyError(f"Account {account_id} not found in store")

    @staticmethod
    def _loads(blob: Any) -> Any:
        """Decode a DuckDB JSON column value to a Python object."""
        if blob is None:
            return None
        if isinstance(blob, (dict, list)):
            return blob
        if isinstance(blob, (bytes, bytearray)):
            blob = blob.decode("utf-8")
        if isinstance(blob, str):
            try:
                return json.loads(blob)
            except (json.JSONDecodeError, ValueError):
                return None
        return blob

    # -------------------------------------------------------------------------
    # GAAD reconstruction (legacy compatibility surface)
    # -------------------------------------------------------------------------

    def _reconstruct_gaad(self, account_id: str) -> AuthDetailsData:
        """Reconstruct a GAAD-shaped dict for *account_id* from DuckDB rows.

        Used by callers (and tests) that historically read the raw stored
        AuthDetailsData blob. Returns a fresh dict each call; mutating it does
        not write back to the store.
        """
        gaad: AuthDetailsData = {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
        }
        rows = self._fetchall(
            "SELECT entity_type, blob FROM principal WHERE account_id = ?",
            [account_id],
        )
        for entity_type, blob in rows:
            decoded = self._loads(blob)
            if not isinstance(decoded, dict):
                continue
            if entity_type == "user":
                cast(list[dict[str, Any]], gaad["UserDetailList"]).append(decoded)
            elif entity_type == "group":
                cast(list[dict[str, Any]], gaad["GroupDetailList"]).append(decoded)
            elif entity_type == "role":
                cast(list[dict[str, Any]], gaad["RoleDetailList"]).append(decoded)
        # Customer-managed policies for this account, plus every AWS-managed
        # policy in the store. The DuckDB schema doesn't track which account
        # ingested each AWS-managed policy (they're keyed by ARN only), so
        # we surface them to every reconstructed account; in practice real
        # GAADs always reference them via ``AttachedManagedPolicies``, so
        # this is a no-op for production data.
        policy_rows = self._fetchall(
            "SELECT blob FROM policy WHERE account_id = ? OR (is_aws_managed AND account_id IS NULL)",
            [account_id],
        )
        for (blob,) in policy_rows:
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                cast(list[dict[str, Any]], gaad["Policies"]).append(decoded)
        return gaad

    # -------------------------------------------------------------------------
    # Dict-like interface
    # -------------------------------------------------------------------------

    def __setitem__(self, account_id: str, auth_details: AuthDetailsData) -> None:
        """Set GAAD data for an account ID."""
        self.clear_permissions_cache(account_id)
        with self._db_lock:
            # Remove any existing rows for this account so __setitem__ replaces
            # rather than merges (matches legacy dict semantics).
            self._wipe_account_iam(account_id)
            self._store.ingest_iam(account_id, auth_details)
            # The principal table changed: drop the read-side snapshot and the
            # per-ARN metadata caches derived from it, so a re-ingest is seen
            # (they are otherwise never invalidated under the snapshot model).
            self._principal_blob_snapshot = None
            self._principal_metadata_cache.clear()
            self._resource_metadata_cache.clear()
        self._known_existing_accounts.add(account_id)
        # Do NOT keep the GAAD dict resident. Eager-caching every account here
        # made the ingesting process retain the whole IAM dataset in RAM — fine
        # for a handful of accounts, fatal at 15GB across parallel workers. The
        # DuckDB store is the source of truth; ``__getitem__`` reconstructs on
        # demand (and caches lazily). Evict so a re-ingest is re-read fresh.
        self._gaad_cache.pop(account_id, None)

    def __getitem__(self, account_id: str) -> AuthDetailsData:
        """Get GAAD data for an account ID.

        Cached. Reconstruction rebuilds the full nested dict from
        DuckDB rows and JSON-parses every policy document — measured
        ~5ms per account, called 9+ times per worker by structural
        edge processors. Stored under the snapshot-model assumption
        (ingest, then query); ``__delitem__`` and ``_wipe_account_iam``
        evict.
        """
        self._require_account(account_id)
        cached = self._gaad_cache.get(account_id)
        if cached is not None:
            return cached
        result = self._reconstruct_gaad(account_id)
        self._gaad_cache[account_id] = result
        return result

    def __delitem__(self, account_id: str) -> None:
        """Remove an account from the store."""
        self._require_account(account_id)
        self.clear_permissions_cache(account_id)
        self._wipe_account_iam(account_id)
        self._known_existing_accounts.discard(account_id)
        self._gaad_cache.pop(account_id, None)

    def __contains__(self, account_id: object) -> bool:
        """Check if an account ID exists in the store."""
        if not isinstance(account_id, str):
            return False
        return self._account_exists(account_id)

    def __iter__(self) -> Iterator[str]:
        """Iterate over account IDs."""
        return iter(self.account_ids)

    def __len__(self) -> int:
        """Return number of accounts in the store."""
        return len(self.account_ids)

    def get(self, account_id: str) -> AuthDetailsData | None:
        """Get GAAD data for an account, or None if not found."""
        if not self._account_exists(account_id):
            return None
        return self._reconstruct_gaad(account_id)

    def items(self) -> Iterator[tuple[str, AuthDetailsData]]:
        """Iterate over (account_id, auth_details) pairs."""
        for aid in self.account_ids:
            yield aid, self._reconstruct_gaad(aid)

    def get_account_ids(self) -> list[str]:
        """Return a list of all AWS account IDs in the store."""
        return self.account_ids

    def keys(self) -> Iterator[str]:
        """Iterate over account IDs."""
        yield from self.account_ids

    def values(self) -> Iterator[AuthDetailsData]:
        """Iterate over auth details."""
        for aid in self.account_ids:
            yield self._reconstruct_gaad(aid)

    def _wipe_account_iam(self, account_id: str) -> None:
        """Delete all IAM rows for *account_id* (used by __setitem__/__delitem__).

        Cascades by ARN to inline_policy, principal_managed_policy, role_trust,
        permissions_boundary, instance_profile, and principal_group.
        """
        with self._db_lock:
            principal_arns = [
                row[0]
                for row in self._con.execute(
                    "SELECT arn FROM principal WHERE account_id = ?",
                    [account_id],
                ).fetchall()
            ]
            if principal_arns:
                placeholders = ",".join("?" * len(principal_arns))
                self._con.execute(
                    f"DELETE FROM inline_policy WHERE principal_arn IN ({placeholders})",
                    principal_arns,
                )
                self._con.execute(
                    f"DELETE FROM principal_managed_policy WHERE principal_arn IN ({placeholders})",
                    principal_arns,
                )
                self._con.execute(
                    f"DELETE FROM role_trust WHERE role_arn IN ({placeholders})",
                    principal_arns,
                )
                self._con.execute(
                    f"DELETE FROM permissions_boundary WHERE principal_arn IN ({placeholders})",
                    principal_arns,
                )
                self._con.execute(
                    f"DELETE FROM principal_group WHERE user_arn IN ({placeholders})",
                    principal_arns,
                )
            self._con.execute("DELETE FROM principal WHERE account_id = ?", [account_id])
            self._con.execute("DELETE FROM policy WHERE account_id = ?", [account_id])
            self._con.execute("DELETE FROM instance_profile WHERE account_id = ?", [account_id])
            self._con.execute(
                "DELETE FROM collection_status WHERE account_id = ? AND service = 'iam'",
                [account_id],
            )

    # -------------------------------------------------------------------------
    # Add methods
    # -------------------------------------------------------------------------

    def add(self, account_id: str, auth_details: AuthDetailsData) -> None:
        """Add GAAD data for a specific account ID."""
        self[account_id] = auth_details

    def add_from_auth_details(self, auth_details: AuthDetailsData) -> str:
        """Add GAAD data, auto-extracting the account ID from ARNs."""
        account_id = self.extract_account_id(auth_details)
        self[account_id] = auth_details
        return account_id

    def add_many(self, auth_details_list: list[AuthDetailsData]) -> list[str]:
        """Add multiple GAAD data entries, auto-extracting account IDs."""
        return [self.add_from_auth_details(ad) for ad in auth_details_list]

    # -------------------------------------------------------------------------
    # Properties
    # -------------------------------------------------------------------------

    @property
    def account_ids(self) -> list[str]:
        """List all account IDs in the store.

        Authoritative source is ``collection_status`` for service ``iam`` —
        any account with an IAM ingest, even an empty one, is present. We
        read from the in-memory mirror (populated at __init__, maintained
        in __setitem__ / __delitem__) to avoid a DB roundtrip per access.
        """
        return list(self._known_existing_accounts)

    # -------------------------------------------------------------------------
    # ARN query helpers
    # -------------------------------------------------------------------------

    def get_auth_details(self, account_id: str | None = None) -> list[AuthDetailsData]:
        """Get GAAD data for specified account or all accounts."""
        if account_id is not None:
            self._require_account(account_id)
            return [self._reconstruct_gaad(account_id)]
        return [self._reconstruct_gaad(aid) for aid in self.account_ids]

    def _entity_arns(self, entity_type: str, account_id: str | None) -> list[str]:
        """Return ARNs for principals of *entity_type*, optionally scoped."""
        return _iam_queries.entity_arns(self, entity_type, account_id)

    def _iter_entity_arns(self, entity_type: str, account_id: str | None) -> Iterator[str]:
        """Stream ARNs for principals of *entity_type*, optionally scoped."""
        yield from _iam_queries.iter_entity_arns(self, entity_type, account_id)

    def get_user_arns(self, account_id: str | None = None) -> list[str]:
        """Get all IAM user ARNs."""
        return self._cached_entity_arns("user", account_id)

    def _cached_entity_arns(self, entity_type: str, account_id: str | None) -> list[str]:
        key = (entity_type, account_id)
        cached = self._entity_arns_cache.get(key)
        if cached is not None:
            return cached
        result = _iam_queries.entity_arns(self, entity_type, account_id)
        self._entity_arns_cache[key] = result
        return result

    def iter_user_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream IAM user ARNs."""
        yield from _iam_queries.iter_entity_arns(self, "user", account_id)

    def get_group_arns(self, account_id: str | None = None) -> list[str]:
        """Get all IAM group ARNs."""
        return self._cached_entity_arns("group", account_id)

    def iter_group_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream IAM group ARNs."""
        yield from _iam_queries.iter_entity_arns(self, "group", account_id)

    def get_role_arns(self, account_id: str | None = None) -> list[str]:
        """Get all IAM role ARNs."""
        return self._cached_entity_arns("role", account_id)

    def iter_role_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream IAM role ARNs."""
        yield from _iam_queries.iter_entity_arns(self, "role", account_id)

    def iter_principal_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream principal ARNs (users + roles), matching evaluator semantics."""
        yield from _iam_queries.iter_entity_arns(self, "user", account_id)
        yield from _iam_queries.iter_entity_arns(self, "role", account_id)

    def get_role_trust_policies(
        self,
        account_id: str | None = None,
        role_arn: str | None = None,
    ) -> dict[str, dict]:
        """Get AssumeRolePolicyDocument (trust policy) for roles."""
        return _iam_queries.get_role_trust_policies(self, account_id, role_arn)

    def get_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get all IAM managed policy ARNs (customer-managed and AWS-managed referenced)."""
        return _iam_queries.get_policy_arns(self, account_id)

    def iter_policy_arns(self, account_id: str | None = None) -> Iterator[str]:
        """Stream managed policy ARNs."""
        yield from _iam_queries.iter_policy_arns(self, account_id)

    def get_custom_managed_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get customer-managed IAM policy ARNs (excludes AWS-managed policies)."""
        return _iam_queries.get_custom_managed_policy_arns(self, account_id)

    def get_inline_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get all synthetic inline policy IDs."""
        return _iam_queries.get_inline_policy_arns(self, account_id)

    def get_instance_profile_arns(self, account_id: str | None = None) -> list[str]:
        """Get all IAM instance profile ARNs."""
        return _iam_queries.get_instance_profile_arns(self, account_id)

    def _iter_role_trust_blobs(self, account_id: str | None) -> Iterator[dict[str, Any]]:
        """Yield decoded trust-policy documents for roles in scope."""
        yield from _iam_queries.iter_role_trust_blobs(self, account_id)

    def _collect_federated_arns_for(self, account_id: str | None) -> set[str]:
        """Extract unique Federated principal ARNs from role trust policies."""
        return _fed_queries.collect_federated_arns_for(self, account_id)

    def get_saml_provider_arns(self, account_id: str | None = None) -> list[str]:
        """Get SAML provider ARNs discovered from role trust policies."""
        return _fed_queries.get_saml_provider_arns(self, account_id)

    def get_oidc_provider_arns(self, account_id: str | None = None) -> list[str]:
        """Get OIDC provider ARNs discovered from role trust policies."""
        return _fed_queries.get_oidc_provider_arns(self, account_id)

    def get_root_arns(self, account_id: str | None = None) -> list[str]:
        """Get root principal ARNs for accounts in the store."""
        return _iam_queries.get_root_arns(self, account_id)

    def get_aws_managed_policy_arns(self, account_id: str | None = None) -> list[str]:
        """Get AWS managed policy ARNs referenced in the GAAD data."""
        return _iam_queries.get_aws_managed_policy_arns(self, account_id)

    # -------------------------------------------------------------------------
    # Permissions caching
    # -------------------------------------------------------------------------

    def get_policy_variable_context(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> PolicyVariableContext:
        """Build known IAM policy variable values for one authorization check.

        Results are cached by ``(principal_arn, resource_arn)``. The
        ``action`` argument is part of the signature for symmetry with
        the conceptual "request context" but doesn't affect any value
        the returned context exposes — same pair yields the same
        context regardless of action.
        """
        cache_key = (principal_arn, resource_arn)
        cached = self._policy_var_context_cache.get(cache_key)
        if cached is not None:
            return cached

        principal = self.get_principal_metadata(principal_arn)
        resource = self.get_resource_metadata(resource_arn)

        principal_account = self._extract_account_from_arn(principal_arn)
        resource_account = (
            resource.get("AccountId")
            if resource is not None
            else self._extract_account_from_arn(resource_arn)
        )
        resource_region = (
            resource.get("Region")
            if resource is not None
            else self._extract_region_from_arn(resource_arn)
        )

        values: dict[str, str] = {
            "aws:principalarn": principal_arn,
        }
        if principal_account:
            values["aws:principalaccount"] = principal_account
        if resource_account:
            values["aws:resourceaccount"] = str(resource_account)
        if resource_region:
            values["aws:requestedregion"] = str(resource_region)

        principal_type = self._principal_type_from_metadata(principal_arn, principal)
        if principal_type:
            values["aws:principaltype"] = principal_type

        if principal is not None and principal_type == "IAMUser":
            username = principal.get("UserName")
            user_id = principal.get("UserId")
            if username:
                values["aws:username"] = str(username)
            if user_id:
                values["aws:userid"] = str(user_id)

        principal_org_id = self._organization_id_for_account(principal_account)
        if principal_org_id:
            values["aws:principalorgid"] = principal_org_id
        resource_org_id = self._organization_id_for_account(
            str(resource_account) if resource_account else None
        )
        if resource_org_id:
            values["aws:resourceorgid"] = resource_org_id

        principal_org_paths = self._organization_path_for_account(principal_account)
        if principal_org_paths:
            values["aws:principalorgpaths"] = principal_org_paths
        resource_org_paths = self._organization_path_for_account(
            str(resource_account) if resource_account else None
        )
        if resource_org_paths:
            values["aws:resourceorgpaths"] = resource_org_paths

        context = PolicyVariableContext(
            values=values,
            principal_tags=normalize_tags(principal.get("Tags") if principal is not None else None),
            resource_tags=normalize_tags(resource.get("Tags") if resource is not None else None),
            principal_known=principal is not None,
            resource_known=resource is not None,
            org_data_known=self.get_organization_data() is not None,
        )
        with self._cache_lock:
            self._policy_var_context_cache[cache_key] = context
        return context

    def policy_source_supports_variables(self, principal_arn: str, action_source: str) -> bool:
        """Return whether the source policy uses a variable-aware policy version."""
        versions = self._get_policy_source_versions(principal_arn)
        source = action_source.rsplit("/", 1)[0]
        return versions.get(source) == "2012-10-17"

    def get_principal_metadata(self, principal_arn: str) -> dict[str, Any] | None:
        """Return collected IAM metadata for a user, role or group ARN.

        Cached per-ARN. The same ARN gets looked up many times during
        graph build (every edge processor touching it, plus
        ``get_resource_metadata`` which delegates here first). Negative
        results (ARN not in store) are cached too.
        """
        cached = self._principal_metadata_cache.get(principal_arn, self._missing_sentinel)
        if cached is not self._missing_sentinel:
            return cached
        if self._principal_blob_snapshot is None:
            with self._db_lock:
                if self._principal_blob_snapshot is None:
                    self._principal_blob_snapshot = {
                        row[0]: row[1]
                        for row in self._fetchall("SELECT arn, blob FROM principal")
                    }
        blob = self._principal_blob_snapshot.get(principal_arn)
        if blob is None:
            result: dict[str, Any] | None = None
        else:
            decoded = self._loads(blob)
            result = decoded if isinstance(decoded, dict) else None
        self._principal_metadata_cache[principal_arn] = result
        return result

    def get_resource_metadata(self, resource_arn: str) -> dict[str, Any] | None:
        """Return collected metadata for a known AWS resource ARN.

        Cached per-ARN; otherwise a long chain of fallback DB queries
        (IAM, policy, S3, EC2 instance, etc.) fires every call.
        """
        cached = self._resource_metadata_cache.get(resource_arn, self._missing_sentinel)
        if cached is not self._missing_sentinel:
            return cached
        result = self._get_resource_metadata_uncached(resource_arn)
        self._resource_metadata_cache[resource_arn] = result
        return result

    def _get_resource_metadata_uncached(self, resource_arn: str) -> dict[str, Any] | None:
        """Underlying resource lookup; do not call directly."""
        iam_resource = self.get_principal_metadata(resource_arn)
        if iam_resource is not None:
            return iam_resource

        policy_metadata = self._get_policy_metadata(resource_arn)
        if policy_metadata is not None:
            return policy_metadata

        s3_metadata = self._get_s3_resource_metadata(resource_arn)
        if s3_metadata is not None:
            return s3_metadata

        # EC2 instance lookup by ARN.
        row = self._fetchone(
            "SELECT account_id, region, blob FROM ec2_instance WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, region, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {**decoded, "Arn": resource_arn, "AccountId": account_id, "Region": region}

        row = self._fetchone(
            "SELECT account_id, blob FROM kms_key WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {**decoded, "AccountId": account_id}

        row = self._fetchone(
            "SELECT account_id, blob FROM ssm_parameter WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {**decoded, "Arn": resource_arn, "AccountId": account_id}

        row = self._fetchone(
            "SELECT account_id, blob FROM lambda_function WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {**decoded, "Arn": resource_arn, "AccountId": account_id}

        row = self._fetchone(
            "SELECT account_id, blob FROM cloudformation_stack WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {**decoded, "Arn": resource_arn, "AccountId": account_id}

        row = self._fetchone(
            "SELECT account_id, blob FROM eks_cluster WHERE arn = ?",
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {
                    **decoded,
                    "Arn": resource_arn,
                    "AccountId": account_id,
                    "Tags": decoded.get("tags", {}),
                }

        row = self._fetchone(
            """
            SELECT ec.account_id, ng.blob
            FROM eks_node_group ng
            LEFT JOIN eks_cluster ec ON ec.arn = ng.cluster_arn
            WHERE ng.arn = ?
            """,
            [resource_arn],
        )
        if row is not None:
            account_id, blob = row
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                return {
                    **decoded,
                    "Arn": resource_arn,
                    "AccountId": account_id,
                    "Tags": decoded.get("tags", {}),
                }

        return None

    def _get_policy_source_versions(self, principal_arn: str) -> dict[str, str | None]:
        """Return source policy name/ARN to policy language version for a principal."""
        if principal_arn in self._policy_source_version_cache:
            return self._policy_source_version_cache[principal_arn]

        account_id = self._extract_account_from_arn(principal_arn)
        if not account_id or not self._account_exists(account_id):
            return {}

        principal = self.get_principal_metadata(principal_arn)
        if principal is None:
            return {}

        try:
            entity_type = _arn_to_entity_type(principal_arn)
        except ValueError:
            return {}

        # Rebuild the GAAD slice this account needs for the legacy traversal.
        auth_details = self._reconstruct_gaad(account_id)
        versions: dict[str, set[str | None]] = {}

        def add_version(source: str | None, policy: dict[str, Any] | None) -> None:
            if not source or not isinstance(policy, dict):
                return
            versions.setdefault(source, set()).add(policy.get("Version"))

        self._add_entity_policy_versions(auth_details, principal, entity_type, add_version)

        if entity_type == EntityType.user:
            for group_name in principal.get("GroupList", []):
                group = self._get_group_object(auth_details, str(group_name))
                if group is not None:
                    self._add_entity_policy_versions(
                        auth_details, group, EntityType.group, add_version
                    )

        for scp in self._scp_policies_by_account.get(account_id, []):
            content = scp.get("Content")
            if isinstance(content, str):
                try:
                    add_version(scp.get("Arn"), json.loads(content))
                except json.JSONDecodeError:
                    continue

        resolved_versions = {
            source: next(iter(source_versions)) if len(source_versions) == 1 else None
            for source, source_versions in versions.items()
        }
        self._policy_source_version_cache[principal_arn] = resolved_versions
        return resolved_versions

    def _add_entity_policy_versions(
        self,
        auth_details: AuthDetailsData,
        entity: dict[str, Any],
        entity_type: EntityType,
        add_version: Callable[[str | None, dict[str, Any] | None], None],
    ) -> None:
        """Collect inline, managed and boundary policy versions for an entity."""
        for policy in entity.get(f"{entity_type.value}PolicyList", []):
            add_version(policy.get("PolicyName"), policy.get("PolicyDocument"))

        policies_by_arn = {
            policy.get("Arn"): policy
            for policy in auth_details.get("Policies", [])
            if policy.get("Arn")
        }
        for attached in entity.get("AttachedManagedPolicies", []):
            policy_arn = attached.get("PolicyArn")
            add_version(policy_arn, self._get_default_policy_document(policies_by_arn.get(policy_arn)))

        boundary_arn = entity.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        add_version(boundary_arn, self._get_default_policy_document(policies_by_arn.get(boundary_arn)))

    @staticmethod
    def _get_default_policy_document(policy: dict[str, Any] | None) -> dict[str, Any] | None:
        """Return the default version document from a managed policy object."""
        return _iam_queries.get_default_policy_document(policy)

    @staticmethod
    def _get_group_object(
        auth_details: AuthDetailsData, group_name: str
    ) -> dict[str, Any] | None:
        """Return a group object by name from GAAD data."""
        return _iam_queries.get_group_object(auth_details, group_name)

    def _get_policy_metadata(self, policy_arn: str) -> dict[str, Any] | None:
        """Return managed-policy metadata for a policy ARN."""
        return _iam_queries.get_policy_metadata(self, policy_arn)

    def _get_s3_resource_metadata(self, resource_arn: str) -> dict[str, Any] | None:
        """Return bucket/object metadata for S3 ARNs."""
        if not resource_arn.startswith("arn:aws:s3:::"):
            return None
        resource = resource_arn.removeprefix("arn:aws:s3:::")
        bucket_name, _, object_key = resource.partition("/")

        bucket_row = self._fetchone(
            """
            SELECT account_id, arn, region, creation_date, policy_blob, acl_blob,
                   bpa_blob, ownership_blob, tags_blob
            FROM s3_bucket WHERE name = ?
            """,
            [bucket_name],
        )
        if bucket_row is None:
            return None
        (
            account_id,
            bucket_arn,
            region,
            creation_date,
            policy_blob,
            acl_blob,
            bpa_blob,
            ownership_blob,
            tags_blob,
        ) = bucket_row

        bucket_dict: dict[str, Any] = {
            "Name": bucket_name,
            "Arn": bucket_arn,
            "Region": region,
            "CreationDate": creation_date,
            "BucketPolicy": self._loads(policy_blob),
            "Acl": self._loads(acl_blob),
            "PublicAccessBlock": self._loads(bpa_blob),
            "OwnershipControls": self._loads(ownership_blob),
            "Tags": self._loads(tags_blob),
        }

        if not object_key:
            return {**bucket_dict, "AccountId": account_id}

        object_row = self._fetchone(
            "SELECT blob FROM s3_object WHERE bucket_arn = ? AND key = ?",
            [bucket_arn, object_key],
        )
        if object_row is not None:
            decoded = self._loads(object_row[0])
            if isinstance(decoded, dict):
                return {
                    **decoded,
                    "Arn": resource_arn,
                    "AccountId": account_id,
                    "BucketArn": bucket_arn,
                    "BucketName": bucket_name,
                }
        return {"Arn": resource_arn, "AccountId": account_id, "BucketName": bucket_name}

    @staticmethod
    def _extract_account_from_arn(arn: str) -> str | None:
        """Extract a 12-digit account ID from an ARN."""
        parts = arn.split(":")
        if len(parts) >= 5 and parts[4].isdigit() and len(parts[4]) == 12:
            return parts[4]
        return None

    @staticmethod
    def _extract_region_from_arn(arn: str) -> str | None:
        """Extract a non-empty region from an ARN."""
        parts = arn.split(":")
        if len(parts) >= 4 and parts[3]:
            return parts[3]
        return None

    def _organization_id_for_account(self, account_id: str | None) -> str | None:
        """Return the loaded AWS Organizations ID for known member accounts."""
        return _org_queries.organization_id_for_account(self, account_id)

    def _organization_path_for_account(self, account_id: str | None) -> str | None:
        """Return the AWS ``PrincipalOrgPaths``-style path for known accounts."""
        return _org_queries.organization_path_for_account(self, account_id)

    @staticmethod
    def _principal_type_from_metadata(
        principal_arn: str,
        principal: dict[str, Any] | None,
    ) -> str | None:
        """Return AWS-style principal type for known principal metadata."""
        if principal_arn.endswith(":root"):
            return "Account"
        if principal is None:
            return None
        if ":user/" in principal_arn:
            return "IAMUser"
        if ":role/" in principal_arn:
            return "AssumedRole"
        if ":group/" in principal_arn:
            return "Group"
        return None

    def _iam_policy_engine(self) -> Any:
        """Return the process-local IAM policy engine, building it (and loading
        the bundled action catalog) on first use."""
        if self._iam_engine is None:
            from awshound.core.evaluation.iam_policy.catalog import ActionCatalog
            from awshound.core.evaluation.iam_policy.engine import IamPolicyEngine

            self._iam_engine = IamPolicyEngine(ActionCatalog.load_bundled())
        return self._iam_engine

    def _compile_cached(self, document: dict[str, Any], source: str) -> Any:
        """Compile a policy document once and reuse it across principals.

        A managed policy attached to many principals compiles a single time;
        keyed by ``(source, canonical document)``.
        """
        engine = self._iam_policy_engine()
        key = (source, json.dumps(engine.normalize(document), sort_keys=True))
        cached = self._policy_compile_cache.get(key)
        if cached is None:
            cached = engine.compile(document, source=source)
            self._policy_compile_cache[key] = cached
        return cached

    def _collect_identity_documents(
        self, principal_arn: str
    ) -> list[tuple[str, dict[str, Any]]]:
        """Collect ``(source, document)`` for every identity policy applying to a
        principal: inline + attached managed, plus — for users — its groups'."""
        parts = principal_arn.split(":")
        if len(parts) < 5 or not parts[4]:
            raise ValueError(f"Cannot determine account from ARN: {principal_arn}")
        bundle = self._get_account_bundle(parts[4])
        entry = bundle.principals.get(principal_arn)
        if entry is None:
            raise EntityNotFoundException(principal_arn)
        entity_type, principal_blob = entry

        owners: list[tuple[str, dict[str, Any]]] = [(principal_arn, principal_blob)]
        if entity_type == "user":
            for group_arn in bundle.groups_by_user.get(principal_arn, ()):
                group_entry = bundle.principals.get(group_arn)
                if group_entry is not None:
                    owners.append((group_arn, group_entry[1]))

        documents: list[tuple[str, dict[str, Any]]] = []
        for owner_arn, blob in owners:
            for key in ("UserPolicyList", "RolePolicyList", "GroupPolicyList"):
                for inline in blob.get(key, []):
                    document = inline.get("PolicyDocument")
                    if isinstance(document, dict):
                        # Source is the bare inline policy name — the key
                        # ``_get_policy_source_versions`` uses for variable
                        # support (and what iam-ape emitted).
                        documents.append((inline.get("PolicyName", ""), document))
            for policy_arn in bundle.managed_by_principal.get(owner_arn, ()):
                blob_policy = bundle.policy_blobs.get(policy_arn)
                if isinstance(blob_policy, dict):
                    document = _default_policy_version(blob_policy)
                    if document is not None:
                        documents.append((policy_arn, document))
        return documents

    def _collect_boundary_documents(
        self, principal_arn: str
    ) -> list[tuple[str, dict[str, Any]]]:
        """Collect the principal's permission-boundary document, if any."""
        parts = principal_arn.split(":")
        if len(parts) < 5 or not parts[4]:
            return []
        bundle = self._get_account_bundle(parts[4])
        boundary_arn = bundle.boundary_by_principal.get(principal_arn, "")
        if not boundary_arn:
            return []
        blob = bundle.policy_blobs.get(boundary_arn)
        if not isinstance(blob, dict):
            return []
        document = _default_policy_version(blob)
        return [(boundary_arn, document)] if document is not None else []

    def _scp_compiled(self, account_id: str) -> list[Any]:
        """Compiled SCP policies for *account_id* (once per account, reused
        across every principal in it). Empty when the account has no SCPs."""
        cached = self._scp_compiled_cache.get(account_id)
        if cached is None:
            cached = [
                self._compile_cached(json.loads(scp["Content"]), scp["Arn"])
                for scp in self._scp_policies_by_account.get(account_id, [])
            ]
            self._scp_compiled_cache[account_id] = cached
        return cached

    def _scp_levels_for_account(self, account_id: str) -> list[list[Any]]:
        """Ordered, per-level compiled SCPs for *account_id* (root -> each OU on
        the account's path -> the account), for the across-level intersection
        AWS applies. Each level is the union of the SCPs attached at that level;
        a level with no attached SCP imposes no restriction and is omitted (the
        ``FullAWSAccess``-present default). Without org hierarchy data, falls
        back to a single level of all the account's SCPs (flat behavior).
        """
        return self._org_policy_levels(
            account_id,
            policy_key="SCPPolicies",
            flat_compiled=self._scp_compiled,
            cache=self._scp_levels_cache,
        )

    def _rcp_levels_for_account(self, account_id: str) -> list[list[Any]]:
        """Ordered, per-level compiled Resource Control Policies for *account_id*,
        with the same hierarchy semantics as :meth:`_scp_levels_for_account`.
        RCPs act as a resource-side guardrail on the account's resources; for a
        principal acting on its own account this composes with the SCP ceiling.
        """
        return self._org_policy_levels(
            account_id,
            policy_key="RCPPolicies",
            flat_compiled=self._rcp_compiled,
            cache=self._rcp_levels_cache,
        )

    def _rcp_compiled(self, account_id: str) -> list[Any]:
        """Compiled RCP policies attached to *account_id* (flat fallback)."""
        return [
            self._compile_cached(json.loads(rcp["Content"]), rcp["Arn"])
            for rcp in self._rcp_policies_by_account.get(account_id, [])
        ]

    def _org_policy_levels(
        self,
        account_id: str,
        *,
        policy_key: str,
        flat_compiled: Any,
        cache: dict[str, list[list[Any]]],
    ) -> list[list[Any]]:
        """Build ordered per-level compiled org policies (SCP or RCP).

        Levels run root -> each OU on the account's path -> the account; each is
        the union of the policies attached at that level. A level with nothing
        attached imposes no restriction and is omitted. Without org hierarchy
        data, falls back to a single flat level of the account's policies.
        """
        cached = cache.get(account_id)
        if cached is not None:
            return cached

        path = self._organization_path_for_account(account_id)
        org_data = self._organization_data
        if path is None or org_data is None:
            compiled = flat_compiled(account_id)
            levels = [compiled] if compiled else []
            cache[account_id] = levels
            return levels

        # Ordered attach-level ids: root + each OU on the path, then the account.
        # Path format: "o-org/r-root/ou-a/ou-b/" (trailing slash).
        segments = [seg for seg in path.split("/") if seg and not seg.startswith("o-")]
        level_ids = [*segments, account_id]

        # Map each attach-target id to the policies attached directly there.
        by_target: dict[str, list[dict[str, Any]]] = {}
        for policy in org_data.get(policy_key, []):
            for target in policy.get("Targets", []):
                by_target.setdefault(target.get("TargetId", ""), []).append(policy)

        levels: list[list[Any]] = []
        for level_id in level_ids:
            attached = by_target.get(level_id, [])
            if not attached:
                continue
            levels.append(
                [self._compile_cached(json.loads(p["Content"]), p["Arn"]) for p in attached]
            )
        cache[account_id] = levels
        return levels

    def _get_account_bundle(self, account_id: str) -> _AccountBundle:
        """Return the pre-loaded per-account bulk data, loading on first access.

        Replaces ~7000 per-principal SELECTs per account with ~5 bulk SELECTs.
        The bundle is shared by all principals in the account (no redundant
        loading) and evicted by ``clear_permissions_cache(account_id)``.
        """
        cached = self._account_bundles.get(account_id)
        if cached is not None:
            return cached
        with self._account_bundles_lock:
            cached = self._account_bundles.get(account_id)
            if cached is not None:
                return cached
            bundle = self._load_account_bundle(account_id)
            self._account_bundles[account_id] = bundle
            return bundle

    def _load_account_bundle(self, account_id: str) -> _AccountBundle:
        """Bulk-load every per-principal SQL slice for *account_id* in ~5
        queries instead of N×5 per-principal queries."""
        # 1) Every principal row in the account.
        principal_rows = self._fetchall(
            "SELECT arn, entity_type, blob FROM principal WHERE account_id = ?",
            [account_id],
        )
        principals: dict[str, tuple[str, dict[str, Any]]] = {}
        for arn, entity_type, blob in principal_rows:
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                principals[arn] = (entity_type, decoded)

        # 2) All managed-policy attachments for principals in the account.
        from collections import defaultdict
        managed_by_principal: dict[str, list[str]] = defaultdict(list)
        for p_arn, pol_arn in self._fetchall(
            """
            SELECT pmp.principal_arn, pmp.policy_arn
            FROM principal_managed_policy pmp
            JOIN principal p ON p.arn = pmp.principal_arn
            WHERE p.account_id = ?
            """,
            [account_id],
        ):
            managed_by_principal[p_arn].append(pol_arn)

        # 3) Permission boundaries for principals in the account.
        boundary_by_principal: dict[str, str] = {}
        for p_arn, pol_arn in self._fetchall(
            """
            SELECT pb.principal_arn, pb.policy_arn
            FROM permissions_boundary pb
            JOIN principal p ON p.arn = pb.principal_arn
            WHERE p.account_id = ?
            """,
            [account_id],
        ):
            if pol_arn:
                boundary_by_principal[p_arn] = pol_arn

        # 4) Group memberships for users in the account.
        groups_by_user: dict[str, list[str]] = defaultdict(list)
        for u_arn, g_arn in self._fetchall(
            """
            SELECT pg.user_arn, pg.group_arn
            FROM principal_group pg
            JOIN principal p ON p.arn = pg.user_arn
            WHERE p.account_id = ?
            """,
            [account_id],
        ):
            groups_by_user[u_arn].append(g_arn)

        # 5) Policy bodies — every customer-managed policy in this account +
        # every AWS-managed policy in the store (account_id IS NULL for those).
        policy_blobs: dict[str, dict[str, Any]] = {}
        for arn, blob in self._fetchall(
            "SELECT arn, blob FROM policy WHERE account_id = ? OR (is_aws_managed AND account_id IS NULL)",
            [account_id],
        ):
            decoded = self._loads(blob)
            if isinstance(decoded, dict):
                policy_blobs[arn] = decoded

        return _AccountBundle(
            account_id=account_id,
            principals=principals,
            managed_by_principal=dict(managed_by_principal),
            boundary_by_principal=boundary_by_principal,
            groups_by_user=dict(groups_by_user),
            policy_blobs=policy_blobs,
        )

    def get_permissions(self, principal_arn: str) -> CompressedPermissions:
        """Get effective permissions for a principal in compressed/bundled form.

        Two principals with identical iam-ape inputs share a single cached
        :class:`CompressedPermissions`. On a fingerprint miss, the iam-ape
        slice is built, evaluated, **compressed immediately**, and only the
        compressed form is cached. The raw ``PermissionsContainer`` is
        dropped — drops per-fingerprint memory ~10-100× depending on policy
        complexity (the per-action fan-out collapses into bundled Statements).
        """
        # Fast path: principal already mapped to a warmed fingerprint.
        key = self._principal_to_input_key.get(principal_arn)
        if key is not None:
            cached = self._permissions_by_input_key.get(key)
            if cached is not None:
                self._cache_stats["principal_hit"] += 1
                return cached

        # Validate ARN and account before computing the key — preserves the
        # legacy contract that an unknown account raises KeyError and an
        # ARN with no account part raises ValueError, regardless of whether
        # the principal itself is in the store.
        parts = principal_arn.split(":")
        if len(parts) < 5 or not parts[4]:
            raise ValueError(f"Cannot determine account from ARN: {principal_arn}")
        account_id = parts[4]
        if not self._account_exists(account_id):
            raise KeyError(f"Account {account_id} not found in store")

        # Need the key to look up the dedup cache.
        if key is None:
            key = self._compute_principal_key(principal_arn)

        # Another principal sharing this fingerprint may already have warmed
        # the cache. Register this principal and return the shared entry.
        cached = self._permissions_by_input_key.get(key)
        if cached is not None:
            with self._cache_lock:
                self._principal_to_input_key[principal_arn] = key
            self._cache_stats["fingerprint_hit"] += 1
            return cached

        # Concurrent-warm coordination: claim the key, or wait for whoever
        # already claimed it. Prevents N threads sharing a fingerprint from
        # each running iam-ape's expensive evaluate().
        with self._in_flight_lock:
            event = self._in_flight_keys.get(key)
            if event is None:
                event = threading.Event()
                self._in_flight_keys[key] = event
                claimed = True
            else:
                claimed = False

        if not claimed:
            event.wait()
            cached = self._permissions_by_input_key.get(key)
            if cached is None:
                # The claimer's evaluation failed and they released without
                # populating the cache. Fail loud — same blast radius as the
                # single-thread fail-loud behavior.
                raise RuntimeError(
                    f"Permissions evaluation failed upstream for fingerprint "
                    f"shared with {principal_arn}"
                )
            with self._cache_lock:
                self._principal_to_input_key[principal_arn] = key
            self._cache_stats["fingerprint_hit"] += 1
            return cached

        # We claimed the key: pay iam-ape's cost. ARN + account validation
        # already done above; `account_id` is in scope. Must release the
        # sentinel in finally so siblings unblock even on failure.
        self._cache_stats["miss"] += 1
        try:
            import time as _time
            t0 = _time.monotonic()

            # In-house engine path: collect the principal's identity policies
            # (inline + managed + group), permission boundary, and the account's
            # SCPs; compile each (cached, so shared policies compile once); then
            # combine into the bundled, query-indexed effective permissions.
            engine = self._iam_policy_engine()
            identity = [
                self._compile_cached(doc, source)
                for source, doc in self._collect_identity_documents(principal_arn)
            ]
            boundary = [
                self._compile_cached(doc, source)
                for source, doc in self._collect_boundary_documents(principal_arn)
            ]
            scp_levels = self._scp_levels_for_account(account_id)
            rcp_levels = self._rcp_levels_for_account(account_id)
            effective = engine.combine(
                identity=identity,
                boundary=boundary or None,
                scp_levels=scp_levels or None,
                rcp_levels=rcp_levels or None,
            )

            # Adapt the engine output to the bitmap-backed query form. Pass
            # ``self`` so resource patterns pre-resolve into BitMaps via the ARN
            # index, reusing the cached pattern→bitmap memoisation.
            from awshound.core.evaluation.compressed_permissions import compress_effective
            compressed = compress_effective(
                effective,
                universe=self.get_arn_universe(),
                store=self,
            )

            elapsed = _time.monotonic() - t0
            if elapsed > 5.0:
                logger.warning(
                    "Slow permissions evaluation for %s: %.1fs",
                    principal_arn, elapsed,
                )
            else:
                logger.debug(
                    "Permissions evaluation for %s: %.2fs", principal_arn, elapsed,
                )

            # Cache-build partial resolution (Phase 4, design plan Q2/Q7):
            # walk every Statement's Condition with an account-scoped-only
            # context and apply attacker-bias outcomes. FALSE -> drop the
            # statement; TRUE -> strip the condition to None; UNKNOWN or
            # mixed/identity/resource-scoped conditions -> keep verbatim
            # for query-time resolution.
            #
            # Architectural rule: this pass applies only to identity-
            # attached policies of the principal whose cache entry this
            # is. Trust policies and resource policies (S3/Lambda/KMS)
            # reference a *source* principal that varies per call — they
            # are resolved at query time, every time, against the source
            # principal's PolicyVariableContext. Do not extend this pass
            # to those evaluators; doing so would create the kind of
            # stale-precondition trap Convention #12 calls out.
            from awshound.core.evaluation.conditions.cache_build_resolution import (
                build_account_scoped_context,
                filter_statements_inplace,
            )
            account_ctx = build_account_scoped_context(
                principal_account=account_id,
                org_id=self._organization_id_for_account(account_id),
                org_paths=self._organization_path_for_account(account_id),
            )
            filter_statements_inplace(
                compressed.allow_by_action, account_ctx, "Allow",
            )
            filter_statements_inplace(
                compressed.deny_by_action, account_ctx, "Deny",
            )

            with self._cache_lock:
                self._permissions_by_input_key.setdefault(key, compressed)
                self._principal_to_input_key[principal_arn] = key
                return self._permissions_by_input_key[key]
        finally:
            with self._in_flight_lock:
                self._in_flight_keys.pop(key, None)
            event.set()

    @property
    def _permissions_cache(self) -> dict[str, CompressedPermissions]:
        """Read-only view of the deduplicated cache as a {arn: compressed} dict.

        Synthesises the legacy ``{principal_arn: <cached>}`` shape from
        ``_principal_to_input_key`` and ``_permissions_by_input_key`` so
        existing call sites (tests, debuggers) can still do ``arn in
        store._permissions_cache`` and ``len(store._permissions_cache)``.
        Values are now CompressedPermissions (post-F2); callers that probed
        the iam-ape ``PermissionsContainer`` shape need to be updated.

        Read-only: mutations don't write back to the real cache. Callers that
        must inject permissions (test helpers) write to the underlying fields
        directly.
        """
        return {
            arn: self._permissions_by_input_key[key]
            for arn, key in self._principal_to_input_key.items()
            if key in self._permissions_by_input_key
        }

    # Methods named iter_*_arns OR get_*_arns are auto-discovered for the
    # universe. New collectors that follow the convention are folded in
    # automatically. Synthetic-ID and composite getters must be explicitly
    # listed below to opt out. We exclude by stem (the part between iter_/get_
    # and _arns) so both iter_X_arns and get_X_arns are excluded together.
    _UNIVERSE_EXCLUDED_STEMS: ClassVar[set[str]] = {
        "inline_policy",  # synthetic AWSHound IDs, not real AWS ARNs
        "principal",      # composite (users + roles), double-counts users/roles
        "policy",         # composite (custom + AWS managed); listed separately
        "ec2_instance_volume",  # takes extra positional args, not callable bare
        "s3_object",      # potentially explosive; filter at collector level if needed
    }

    def _ensure_arn_index(self) -> None:
        """Lazy-build the ARN→int index AND a frozenset cache of the universe.

        Double-checked locking: the list field is set LAST as the readiness
        signal so concurrent readers that see it populated also see the
        dict + frozenset.
        """
        if self._int_to_arn_index is not None:
            return
        with self._arn_index_lock:
            if self._int_to_arn_index is not None:
                return
            arns = list(self.iter_target_universe())
            arn_to_int = {arn: i for i, arn in enumerate(arns)}
            universe = frozenset(arns)
            # Publish supporting state first, readiness signal last.
            self._arn_to_int_index = arn_to_int
            self._arn_universe_cache = universe
            self._int_to_arn_index = arns

    def get_arn_universe(self) -> frozenset[str]:
        """Return the cached frozenset of every ARN in the universe.

        Lazy-built on first access. Used by compress() to avoid re-iterating
        the DuckDB-backed iter_target_universe() on every per-fingerprint
        warm — that was a major slowdown after F3 was added.
        """
        self._ensure_arn_index()
        assert self._arn_universe_cache is not None
        return self._arn_universe_cache

    def resolve_pattern_to_bitmap(self, pattern: str):  # type: ignore[no-untyped-def]
        """Memoised pattern→BitMap resolver. Many statements across
        fingerprints share the same resource pattern; cache so the
        universe scan is paid once per unique pattern across the whole
        build, not once per Statement.
        """
        cached = self._pattern_bitmap_cache.get(pattern)
        if cached is not None:
            return cached
        from pyroaring import BitMap

        from awshound.core.evaluation.trust_policy import arn_pattern_to_regex
        self._ensure_arn_index()
        assert self._arn_to_int_index is not None
        regex = arn_pattern_to_regex(pattern)
        bm = BitMap()
        for arn, idx in self._arn_to_int_index.items():
            if regex.match(arn):
                bm.add(idx)
        with self._pattern_bitmap_lock:
            self._pattern_bitmap_cache.setdefault(pattern, bm)
            return self._pattern_bitmap_cache[pattern]

    def arn_to_int(self, arn: str) -> int | None:
        """Return the int id for *arn*, or ``None`` if not in the universe.

        Stable for the lifetime of the store. Used by Statement.matched_arns
        bitmaps to do O(1) target-membership checks instead of frozenset[str]
        lookups (saves ~50× memory for broad patterns like "all S3 buckets").
        """
        self._ensure_arn_index()
        assert self._arn_to_int_index is not None
        return self._arn_to_int_index.get(arn)

    def int_to_arn(self, idx: int) -> str | None:
        """Return the ARN for *idx*, or ``None`` if out of range."""
        self._ensure_arn_index()
        assert self._int_to_arn_index is not None
        if 0 <= idx < len(self._int_to_arn_index):
            return self._int_to_arn_index[idx]
        return None

    def iter_target_universe(self) -> Iterator[str]:
        """Yield every real ARN known to the store across all accounts.

        Auto-discovered via introspection: any method named ``iter_<X>_arns``
        OR ``get_<X>_arns`` is included unless its stem appears in
        :attr:`_UNIVERSE_EXCLUDED_STEMS`. ``iter_`` is preferred when both
        exist (streaming, lower peak memory). Used by the compressed
        permissions cache to pre-resolve resource patterns into matched-ARN
        sets so query-time matching is set membership rather than regex.
        """
        # Map stem -> chosen method name (prefer iter_*_arns if available).
        chosen: dict[str, str] = {}
        for name in dir(type(self)):
            if name.endswith("_arns"):
                if name.startswith("iter_"):
                    stem = name[5:-5]
                elif name.startswith("get_"):
                    stem = name[4:-5]
                else:
                    continue
            else:
                continue
            if stem in self._UNIVERSE_EXCLUDED_STEMS:
                continue
            # Prefer iter_* over get_* when both exist.
            existing = chosen.get(stem)
            if existing is None or (
                existing.startswith("get_") and name.startswith("iter_")
            ):
                chosen[stem] = name

        for name in chosen.values():
            method = getattr(self, name)
            if not callable(method):
                continue
            try:
                yield from method()
            except TypeError:
                # Getter requires positional args (rare); skip rather than crash.
                continue

    def get_compressed_permissions(self, principal_arn: str):  # type: ignore[no-untyped-def]
        """Alias for :meth:`get_permissions`.

        Kept for backwards-compatibility with code that called the explicit
        "give me the compressed form" method. As of F2, ``get_permissions``
        itself returns CompressedPermissions, so this is a thin pass-through.
        """
        return self.get_permissions(principal_arn)

    def get_cache_sizes(self) -> dict[str, int]:
        """Return shallow byte sizes of each in-memory cache.

        Uses ``sys.getsizeof`` which reports container overhead (dict slots,
        BitMap byte counts) but doesn't recurse into Python objects. Adequate
        for diagnosing growth trajectories across per-account flushes; not a
        replacement for tracemalloc when you need allocation-line precision.

        Memory growth detection: publish these into metrics.json at each
        per-account flush (see GraphBuilder._publish_cache_stats) and watch
        which key climbs monotonically across accounts.
        """
        import sys
        # For collections, we want the SUM of container + contained entries.
        def deep_size(container) -> int:  # type: ignore[no-untyped-def]
            if container is None:
                return 0
            try:
                # Sum the values' getsizeof too — BitMap and AccountBundle
                # both report their actual byte footprint via __sizeof__.
                base = sys.getsizeof(container)
                if isinstance(container, dict):
                    base += sum(sys.getsizeof(v) for v in container.values())
                return base
            except Exception:
                return 0

        return {
            "permissions_by_input_key_bytes": deep_size(self._permissions_by_input_key),
            "principal_to_input_key_bytes":   deep_size(self._principal_to_input_key),
            "account_bundles_bytes":          deep_size(self._account_bundles),
            "scp_expanded_cache_bytes":       deep_size(self._scp_expanded_cache),
            "group_inputs_cache_bytes":       deep_size(self._group_inputs_cache),
        }

    def get_cache_stats(self) -> dict[str, int]:
        """Return a snapshot of permissions-cache hit/miss counters.

        Keys: ``principal_hit`` (principal already mapped + key cached),
        ``fingerprint_hit`` (key shared with another principal), ``miss``
        (iam-ape evaluation ran). Used by the build orchestrator to publish
        live cache metrics after each per-account boundary.
        """
        return dict(self._cache_stats)

    def is_principal_warmed(self, principal_arn: str) -> bool:
        """Return True if *principal_arn*'s fingerprint is already in the cache.

        Cheaper than ``principal_arn not in self._permissions_cache`` was in
        the pre-dedup design — checks both maps without invoking iam-ape.
        Used by per-account workers to skip principals whose fingerprints
        another principal in the same account already computed for.
        """
        key = self._principal_to_input_key.get(principal_arn)
        return key is not None and key in self._permissions_by_input_key

    def _compute_principal_key(self, principal_arn: str) -> tuple:
        """Compute the iam-ape input fingerprint for a principal.

        The key uniquely identifies the set of inputs iam-ape's
        ``EffectivePolicyEvaluator.evaluate()`` will read for this principal.
        Two principals returning the same key produce byte-identical
        ``PermissionsContainer`` outputs and so share a cache entry.

        Composition (Option B, content-hashed):
            (entity_type, account_id, managed_policy_hashes,
             inline_policy_hashes, boundary_hash, group_inputs)

        - ``entity_type`` and ``account_id`` are bare strings.
        - ``managed_policy_hashes``: sorted tuple of SHA256(normalize_policy(
          default_version_document)) for each attached managed policy ARN.
        - ``inline_policy_hashes``: sorted tuple of SHA256(normalize_policy(
          policy_document)) for each inline policy on the principal.
        - ``boundary_hash``: SHA256 of the boundary policy content, or ``b""``
          if no boundary.
        - ``group_inputs``: for users, sorted tuple of each group's
          ``_compute_group_inputs`` result. Empty for roles/groups.

        ``account_id`` stands in for the SCP set (per-account in the existing
        ``_scp_expanded_cache``). Principals in different accounts therefore
        cannot share fingerprints — flush by account_id is structurally safe.
        """
        parts = principal_arn.split(":")
        if len(parts) < 5 or not parts[4]:
            raise ValueError(f"Cannot determine account from ARN: {principal_arn}")
        account_id = parts[4]

        # Read from the per-account bundle (loaded once per account) instead
        # of N×5 per-principal DuckDB queries. The bundle is shared across
        # principals in the same account and across concurrent warm threads.
        bundle = self._get_account_bundle(account_id)
        entry = bundle.principals.get(principal_arn)
        if entry is None:
            raise EntityNotFoundException(principal_arn)
        entity_type, principal_blob = entry

        managed_arns = bundle.managed_by_principal.get(principal_arn, ())
        managed_hashes = tuple(sorted(
            self._policy_content_hash_from_bundle(arn, bundle) for arn in managed_arns
        ))

        inline_hashes = tuple(sorted(
            self._inline_policy_hashes_from_blob(entity_type, principal_blob)
        ))

        boundary_arn = bundle.boundary_by_principal.get(principal_arn, "")
        boundary_hash = (
            self._policy_content_hash_from_bundle(boundary_arn, bundle)
            if boundary_arn else b""
        )

        if entity_type == "user":
            group_arns = bundle.groups_by_user.get(principal_arn, ())
            group_inputs = tuple(sorted(
                self._compute_group_inputs_from_bundle(g, bundle) for g in group_arns
            ))
        else:
            group_inputs = ()

        return (
            entity_type,
            account_id,
            managed_hashes,
            inline_hashes,
            boundary_hash,
            group_inputs,
        )

    def _compute_group_inputs_from_bundle(
        self, group_arn: str, bundle: _AccountBundle,
    ) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
        """Bundle-backed version of ``_compute_group_inputs``.

        Groups are policy aggregations (not principals — you cannot
        authenticate as a group). Reads the group's managed attachments,
        inline policies, and policy bodies from the per-account bundle
        instead of hitting DuckDB per call.
        """
        cached = self._group_inputs_cache.get(group_arn)
        if cached is not None:
            return cached

        managed_arns = bundle.managed_by_principal.get(group_arn, ())
        managed_hashes = tuple(sorted(
            self._policy_content_hash_from_bundle(arn, bundle) for arn in managed_arns
        ))
        # Group's own row holds its inline policies (GroupPolicyList).
        entry = bundle.principals.get(group_arn)
        if entry is not None:
            _, group_blob = entry
            inline_hashes = tuple(sorted(
                self._inline_policy_hashes_from_blob("group", group_blob)
            ))
        else:
            inline_hashes = ()
        result = (managed_hashes, inline_hashes)
        with self._cache_lock:
            self._group_inputs_cache.setdefault(group_arn, result)
        return result

    def _compute_group_inputs(
        self, group_arn: str
    ) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
        """Backwards-compat shim — loads the bundle for the group's account
        and delegates to the bundle-aware path. Lets external callers + tests
        keep using the existing API without changes."""
        cached = self._group_inputs_cache.get(group_arn)
        if cached is not None:
            return cached
        parts = group_arn.split(":")
        if len(parts) < 5:
            return ((), ())
        bundle = self._get_account_bundle(parts[4])
        return self._compute_group_inputs_from_bundle(group_arn, bundle)

    def _policy_content_hash_from_bundle(
        self, policy_arn: str, bundle: _AccountBundle
    ) -> bytes:
        """Bundle-backed version of ``_policy_content_hash``. Reads the
        policy blob from the bundle's preloaded ``policy_blobs`` dict.
        """
        policy_obj = bundle.policy_blobs.get(policy_arn)
        if not isinstance(policy_obj, dict):
            return b""
        return _managed_policy_hash(policy_obj)

    def _policy_content_hash(self, policy_arn: str) -> bytes:
        """Backwards-compat shim — fetches the single policy blob via SQL
        and hashes it. Slow path retained for callers outside the per-account
        warm flow."""
        row = self._fetchone(
            "SELECT blob FROM policy WHERE arn = ? LIMIT 1", [policy_arn]
        )
        if row is None:
            return b""
        policy_obj = self._loads(row[0])
        if not isinstance(policy_obj, dict):
            return b""
        return _managed_policy_hash(policy_obj)

    def _inline_policy_hashes_from_blob(
        self, entity_type: str, principal_obj: dict[str, Any]
    ) -> list[bytes]:
        """Bundle-backed version of ``_inline_policy_hashes``. Takes the
        already-decoded principal blob (loaded once into the bundle) so no
        per-call SQL fetch is needed."""
        list_key = f"{entity_type.capitalize()}PolicyList"
        inline_list = principal_obj.get(list_key) or []
        if not isinstance(inline_list, list):
            return []

        hashes: list[bytes] = []
        for entry in inline_list:
            if not isinstance(entry, dict):
                continue
            document = entry.get("PolicyDocument")
            if not isinstance(document, dict):
                continue
            hashes.append(_policy_document_hash(document))
        return hashes

    def _inline_policy_hashes(self, principal_arn: str) -> list[bytes]:
        """Backwards-compat shim — fetches the principal blob via SQL and
        extracts hashes. Slow path retained for callers outside the bundle
        flow."""
        row = self._fetchone(
            "SELECT entity_type, blob FROM principal WHERE arn = ?", [principal_arn]
        )
        if row is None:
            return []
        entity_type, blob = row
        principal_obj = self._loads(blob)
        if not isinstance(principal_obj, dict):
            return []
        return self._inline_policy_hashes_from_blob(entity_type, principal_obj)

    def precompute_permissions(
        self,
        account_id: str | None = None,
        *,
        max_workers: int = 1,
    ) -> None:
        """Eagerly warm ``_permissions_cache`` via the per-principal path.

        Per-principal lazy build replaced the per-account evaluator
        construction, so this method is now strictly a cache-warming
        primitive — useful for the builder loop and for tests that assert
        the cache is populated.
        """
        if account_id is not None:
            self._require_account(account_id)
            account_ids = [account_id]
        else:
            account_ids = self.account_ids

        arns_to_compute: list[str] = []
        for aid in account_ids:
            for user_arn in self.get_user_arns(aid):
                if not self.is_principal_warmed(user_arn):
                    arns_to_compute.append(user_arn)
            for role_arn in self.get_role_arns(aid):
                if not self.is_principal_warmed(role_arn):
                    arns_to_compute.append(role_arn)

        if not arns_to_compute:
            return

        if max_workers <= 1:
            for arn in arns_to_compute:
                self.get_permissions(arn)
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {executor.submit(self.get_permissions, arn): arn for arn in arns_to_compute}
                for future in as_completed(futures):
                    future.result()

    def clear_permissions_cache(self, account_id: str | None = None) -> None:
        """Clear cached permissions; per-account variant also evicts SCP cache.

        With fingerprint-based dedup, per-account eviction relies on the
        ``account_id`` slot in the input key: principals in different accounts
        can never share a fingerprint (SCP sets differ), so evicting all
        keys belonging to *account_id* is structurally safe.
        """
        with self._cache_lock:
            if account_id is None:
                self._principal_to_input_key.clear()
                self._permissions_by_input_key.clear()
                self._group_inputs_cache.clear()
                self._policy_source_version_cache.clear()
                self._scp_expanded_cache.clear()
                self._scp_compiled_cache.clear()
                self._scp_levels_cache.clear()
                self._rcp_levels_cache.clear()
                self._policy_compile_cache.clear()
                self._account_bundles.clear()
                # F3 caches — only cleared on full-cache reset, not per-account
                # (the universe and pattern bitmaps are immutable for the build).
                self._arn_to_int_index = None
                self._int_to_arn_index = None
                self._arn_universe_cache = None
                self._pattern_bitmap_cache.clear()
            else:
                self._scp_expanded_cache.pop(account_id, None)
                self._scp_compiled_cache.pop(account_id, None)
                self._scp_levels_cache.pop(account_id, None)
                self._rcp_levels_cache.pop(account_id, None)
                self._account_bundles.pop(account_id, None)
                account_suffix = f"iam::{account_id}:"
                # Evict principals belonging to this account, and their keys.
                arns_to_evict = [
                    arn for arn in self._principal_to_input_key
                    if _IAM_ARN_PARTITION_RE.match(arn) and account_suffix in arn
                ]
                keys_to_evict: set[tuple] = set()
                for arn in arns_to_evict:
                    keys_to_evict.add(self._principal_to_input_key.pop(arn))
                for key in keys_to_evict:
                    self._permissions_by_input_key.pop(key, None)
                # Evict per-group input cache for this account too.
                group_arns_to_evict = [
                    g for g in self._group_inputs_cache
                    if _IAM_ARN_PARTITION_RE.match(g) and account_suffix in g
                ]
                for g in group_arns_to_evict:
                    self._group_inputs_cache.pop(g, None)
                # Version cache is principal-ARN-keyed; same eviction rule.
                version_keys_to_evict = [
                    k for k in self._policy_source_version_cache
                    if _IAM_ARN_PARTITION_RE.match(k) and account_suffix in k
                ]
                for k in version_keys_to_evict:
                    self._policy_source_version_cache.pop(k, None)

    # -------------------------------------------------------------------------
    # Static helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _collect_federated_arns(auth_details: AuthDetailsData) -> set[str]:
        """Extract unique Federated principal ARNs from all role trust policies."""
        arns: set[str] = set()
        for role in auth_details.get("RoleDetailList", []):
            trust_policy = role.get("AssumeRolePolicyDocument", {})
            for stmt in trust_policy.get("Statement", []):
                principal = stmt.get("Principal", {})
                if isinstance(principal, dict):
                    federated = principal.get("Federated")
                    if isinstance(federated, str):
                        arns.add(federated)
                    elif isinstance(federated, list):
                        arns.update(federated)
        return arns

    @staticmethod
    def extract_account_id(auth_details: AuthDetailsData) -> str:
        """Extract AWS account ID from ARNs in GAAD data."""
        for key in _LIST_KEYS:
            for entry in cast(list[dict[str, Any]], auth_details.get(key, [])):
                arn = entry.get("Arn", "")
                match = _ARN_ACCOUNT_RE.search(arn)
                if match:
                    return match.group(1)
        raise ValueError("No ARN with an account ID found in auth details.")
