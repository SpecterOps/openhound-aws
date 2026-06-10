"""Pipeline metrics collection for performance profiling.

Activated via ``--metrics`` on the CLI. Collects wall-clock timings for every
pipeline phase and per-collector/per-processor breakdowns, then prints a
human-readable report and optionally writes a machine-readable JSON file.

Usage::

    metrics = PipelineMetrics()
    with metrics.phase("iam_actions_update"):
        scrape_iam_actions()
    metrics.set("accounts", 3)
    metrics.print_report()
    metrics.write_json(Path("metrics.json"))
"""

from __future__ import annotations

import json
import os
import platform
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import resource as _resource  # POSIX-only stdlib module
except ImportError:  # pragma: no cover - Windows fallback
    _resource = None  # type: ignore[assignment]


def _current_rss_kb() -> int | None:
    """Return the current process's resident set size in kilobytes.

    Uses :func:`resource.getrusage` which is cheap (one syscall) and avoids
    the overhead of ``tracemalloc``. Returns ``None`` on platforms without
    the ``resource`` module (e.g. Windows).

    On Linux ``ru_maxrss`` is reported in kilobytes; on macOS it is reported
    in bytes. We normalise to kilobytes so callers can treat the value
    uniformly.
    """
    if _resource is None:
        return None
    rss = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        # macOS reports bytes; convert to kilobytes.
        return rss // 1024
    return rss


@dataclass
class PhaseResult:
    """Timing result for a single pipeline phase."""

    name: str
    elapsed: float
    children: list[PhaseResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "elapsed_s": round(self.elapsed, 4)}
        if self.children:
            d["children"] = [c.to_dict() for c in sorted(self.children, key=lambda x: -x.elapsed)]
        return d


class PipelineMetrics:
    """Collect and report pipeline performance metrics."""

    def __init__(self) -> None:
        self._phases: list[PhaseResult] = []
        self._counters: dict[str, int] = {}
        self._meta: dict[str, Any] = {}
        self._current_phase: PhaseResult | None = None
        self._start_time: float = time.monotonic()
        # Serialises concurrent dump_to() calls from per-account workers.
        self._dump_lock = threading.Lock()

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        """Time a top-level pipeline phase."""
        result = PhaseResult(name=name, elapsed=0.0)
        parent = self._current_phase
        t0 = time.monotonic()
        self._current_phase = result
        try:
            yield
        finally:
            result.elapsed = time.monotonic() - t0
            self._current_phase = parent
            if parent is not None:
                parent.children.append(result)
            else:
                self._phases.append(result)

    def record_child(self, name: str, elapsed: float) -> None:
        """Record a timed sub-operation under the current phase."""
        child = PhaseResult(name=name, elapsed=elapsed)
        if self._current_phase is not None:
            self._current_phase.children.append(child)
        else:
            self._phases.append(child)

    def set(self, key: str, value: int) -> None:
        """Set a counter value (e.g. node count, edge count)."""
        self._counters[key] = value

    def increment(self, key: str, amount: int = 1) -> None:
        """Increment a counter."""
        self._counters[key] = self._counters.get(key, 0) + amount

    def set_meta(self, key: str, value: Any) -> None:
        """Set metadata (e.g. workers, python version)."""
        self._meta[key] = value

    def total_elapsed(self) -> float:
        return time.monotonic() - self._start_time

    def snapshot_rss(self, label: str) -> None:
        """Record a single-point RSS reading under *label*.

        Called from the CLI between streaming phases to capture the
        "highwater" reading without the per-allocation overhead of
        ``tracemalloc``. Silently no-ops when :mod:`resource` isn't
        available.
        """
        rss = _current_rss_kb()
        if rss is not None:
            self._counters[f"rss_kb_at_{label}"] = rss

    def record_peak_rss(self) -> None:
        """Record the process's peak resident set size in kilobytes.

        Should be called once near the end of the run, just before writing
        the metrics file. Cheap — one syscall via :func:`resource.getrusage`.
        """
        rss = _current_rss_kb()
        if rss is not None:
            self._counters["peak_rss_kb"] = rss

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_elapsed_s": round(self.total_elapsed(), 4),
            "environment": {
                "python": sys.version,
                "platform": platform.platform(),
                **self._meta,
            },
            "counters": dict(sorted(self._counters.items())),
            "phases": [p.to_dict() for p in self._phases],
        }

    def print_report(self) -> None:
        """Print a formatted metrics report to stderr."""
        total = self.total_elapsed()
        lines = [
            "",
            "=" * 64,
            "  PIPELINE METRICS",
            "=" * 64,
        ]

        # Counters
        if self._counters:
            lines.append("")
            for key, value in sorted(self._counters.items()):
                lines.append(f"  {key:.<40s} {value:>10,}")

        # Phases
        lines.append("")
        lines.append(f"  {'Phase':<40s} {'Time':>8s}  {'%':>5s}")
        lines.append(f"  {'-' * 40} {'-' * 8}  {'-' * 5}")

        for phase in self._phases:
            pct = (phase.elapsed / total * 100) if total > 0 else 0
            lines.append(f"  {phase.name:<40s} {phase.elapsed:>7.2f}s  {pct:>4.1f}%")
            for child in sorted(phase.children, key=lambda c: -c.elapsed):
                lines.append(f"    {child.name:<38s} {child.elapsed:>7.2f}s")

        lines.append(f"  {'-' * 40} {'-' * 8}  {'-' * 5}")
        lines.append(f"  {'TOTAL':<40s} {total:>7.2f}s")
        lines.append("=" * 64)
        lines.append("")

        print("\n".join(lines), file=sys.stderr)

    def write_json(self, path: Path) -> None:
        """Write metrics as JSON for machine consumption."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    def dump_to(self, path: Path) -> None:
        """Atomically write the current metrics snapshot to *path*.

        Safe to call from concurrent per-account workers — writes to a
        ``.tmp`` sibling and renames, so readers never see a partially-written
        file. Serialised internally via a lock so two concurrent dumps don't
        interleave their JSON payloads.
        """
        with self._dump_lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + ".tmp")
            with open(tmp, "w") as f:
                json.dump(self.to_dict(), f, indent=2)
            os.replace(tmp, path)


class NoopMetrics:
    """Drop-in replacement that does nothing when metrics are disabled."""

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        yield

    def record_child(self, name: str, elapsed: float) -> None:
        pass

    def set(self, key: str, value: int) -> None:
        pass

    def increment(self, key: str, amount: int = 1) -> None:
        pass

    def set_meta(self, key: str, value: Any) -> None:
        pass

    def snapshot_rss(self, label: str) -> None:
        pass

    def record_peak_rss(self) -> None:
        pass

    def write_json(self, path: Path) -> None:
        pass

    def dump_to(self, path: Path) -> None:
        pass

    def print_report(self) -> None:
        pass
