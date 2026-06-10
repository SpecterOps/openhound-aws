"""The AWS IAM action catalog: every action per service, used to expand
wildcard actions (``s3:*``, ``iam:Get*``, ``*``) and the ``NotAction`` complement.

The catalog is principal-agnostic data. In production it loads from a bundled,
pre-parsed snapshot; tests construct it from an in-memory mapping.
"""

from __future__ import annotations

import fnmatch
import gzip
from collections.abc import Mapping
from pathlib import Path

import orjson

# The bundled, pre-parsed snapshot lives alongside this module. It is generated
# by ``scripts/refresh_iam_actions.py`` (a maintainer step) and committed.
_BUNDLED_SNAPSHOT = Path(__file__).with_name("data") / "aws_actions.json.gz"


_SECONDS_PER_DAY = 86400


def save_snapshot(
    actions_by_service: Mapping[str, Mapping[str, str]],
    path: Path,
    *,
    source: str | None = None,
    generated_at: int | None = None,
) -> None:
    """Write the action catalog to a gzipped-JSON snapshot at *path*.

    The on-disk form is a provenance envelope ``{schema_version, source,
    generated_at, actions}`` where ``actions`` is the ``{service: {action:
    access_level}}`` mapping. ``generated_at`` is a unix timestamp; recording it
    lets :meth:`ActionCatalog.is_stale` flag a snapshot that has drifted behind
    AWS. Pre-envelope flat snapshots still load (see :meth:`ActionCatalog.load`).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    envelope = {
        "schema_version": 1,
        "source": source,
        "generated_at": generated_at,
        "actions": actions_by_service,
    }
    path.write_bytes(gzip.compress(orjson.dumps(envelope)))


class ActionCatalog:
    """Expand IAM action patterns against the set of known AWS actions."""

    def __init__(
        self,
        actions_by_service: Mapping[str, Mapping[str, str]],
        provenance: Mapping[str, object] | None = None,
    ) -> None:
        # service (lowercase) -> {CanonicalActionName: access_level}
        self._by_service: dict[str, dict[str, str]] = {
            service.lower(): dict(actions) for service, actions in actions_by_service.items()
        }
        # service -> {lowercased action name: canonical action name}, for
        # case-insensitive lookup that returns AWS's canonical casing.
        self._canonical: dict[str, dict[str, str]] = {
            service: {name.lower(): name for name in actions}
            for service, actions in self._by_service.items()
        }
        self._provenance = dict(provenance) if provenance is not None else None

    @classmethod
    def load(cls, path: Path) -> ActionCatalog:
        """Load a catalog from a gzipped-JSON snapshot at *path* (envelope or,
        for backward compatibility, a pre-provenance flat mapping)."""
        raw = orjson.loads(gzip.decompress(Path(path).read_bytes()))
        if isinstance(raw, dict) and raw.get("schema_version"):
            return cls(raw.get("actions", {}), provenance=raw)
        return cls(raw)

    @property
    def provenance(self) -> dict[str, object] | None:
        """The snapshot's recorded provenance (source/generated_at), or ``None``
        for a pre-provenance flat snapshot."""
        return self._provenance

    @property
    def generated_at(self) -> int | None:
        """Unix timestamp the snapshot was generated, or ``None`` if unrecorded."""
        if self._provenance is None:
            return None
        ts = self._provenance.get("generated_at")
        return int(ts) if isinstance(ts, (int, float)) else None

    def is_stale(self, *, now: float, max_age_days: float = 90) -> bool:
        """Whether the snapshot is older than *max_age_days* as of *now* (a unix
        timestamp). An unrecorded generation time reads as stale — its freshness
        cannot be verified, so it should be refreshed."""
        generated = self.generated_at
        if generated is None:
            return True
        return (now - generated) > max_age_days * _SECONDS_PER_DAY

    @classmethod
    def load_bundled(cls) -> ActionCatalog:
        """Load the catalog from the snapshot bundled with the package."""
        return cls.load(_BUNDLED_SNAPSHOT)

    def __contains__(self, action: str) -> bool:
        """Whether *action* is a known AWS action (case-insensitive)."""
        service, _, name = action.partition(":")
        return name.lower() in self._canonical.get(service.lower(), {})

    def all_actions(self) -> frozenset[str]:
        """Every action across every service (used for ``*`` and ``NotAction``)."""
        return frozenset(
            f"{service}:{name}"
            for service, actions in self._by_service.items()
            for name in actions
        )

    def expand(self, pattern: str) -> frozenset[str]:
        """Expand a single policy ``Action`` entry to the concrete actions it names."""
        if pattern == "*":
            return self.all_actions()
        service, _, name = pattern.partition(":")
        service = service.lower()
        actions = self._by_service.get(service, {})
        if "*" in name or "?" in name:
            name_lower = name.lower()
            return frozenset(
                f"{service}:{canonical}"
                for canonical in actions
                if fnmatch.fnmatchcase(canonical.lower(), name_lower)
            )
        canonical = self._canonical.get(service, {}).get(name.lower())
        if canonical is not None:
            return frozenset({f"{service}:{canonical}"})
        # Unknown action (newer than our snapshot): pass it through so a policy
        # referencing it still produces a grant. Service prefix is lowercased.
        return frozenset({f"{service}:{name}"})
