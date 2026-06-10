"""Dependency-DAG topo-sorter for edge processors.

Builds the dependency graph by reading each processor's ``consumes``
(set of edge kinds it depends on) and ``edge_kind`` (the kind it
produces). The resulting wave list is consumed by the wave-aware runner:
wave ``N`` contains every processor whose dependencies fit entirely in
the kinds produced by waves ``0..N-1``.

Three correctness checks run at startup before any work is dispatched:

1. **No duplicate producers** — two processors emitting the same
   ``edge_kind`` would race; meta-edges and pure composites all opt in
   to unique kinds.
2. **No unbound consumes** — a processor that consumes a kind no
   registered processor produces would silently always emit nothing;
   that's a configuration bug, so reject it loudly.
3. **No cycles** — the topo-sort can't terminate, so the runner would
   loop forever. Cycles are reported with the offending kinds.

All three are surfaced via :class:`DagError`, which the caller wraps in
a clean log + abort.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from awshound.core.graph.edges.base import BaseEdgeProcessor


class DagError(RuntimeError):
    """Raised when the processor set can't be wired into a valid DAG."""


def compute_waves(
    processors: Iterable[BaseEdgeProcessor],
) -> list[list[BaseEdgeProcessor]]:
    """Topologically sort *processors* into execution waves.

    Args:
        processors: Iterable of processor instances. Order is irrelevant
            — the sort is fully determined by each processor's
            ``edge_kind`` and ``consumes`` properties.

    Returns:
        A list of waves. Each wave is a list of processors. Within a
        wave, processor order matches the input order so failures are
        reproducible across runs.

    Raises:
        DagError: When two processors produce the same kind, when any
            processor consumes a kind nobody produces, or when the
            dependency graph has a cycle.
    """
    procs: list[BaseEdgeProcessor] = list(processors)
    if not procs:
        return []

    # Build kind -> producer map and validate uniqueness.
    producer: dict[str, BaseEdgeProcessor] = {}
    for p in procs:
        kind = p.edge_kind
        if kind in producer:
            raise DagError(
                f"duplicate producer for edge kind {kind!r}: "
                f"{type(producer[kind]).__name__} and {type(p).__name__}"
            )
        producer[kind] = p

    # Validate that every consumed kind has a producer.
    for p in procs:
        unbound = {k for k in p.consumes if k not in producer}
        if unbound:
            raise DagError(
                f"{type(p).__name__} consumes unbound kind(s) {sorted(unbound)!r}; "
                f"no registered processor produces them"
            )

    # Iterative Kahn-style wave computation: at each step take every
    # processor whose ``consumes`` is fully satisfied by already-scheduled
    # producers. Stop when nothing scheduled this round — anything left
    # is part of a cycle.
    scheduled_kinds: set[str] = set()
    remaining = list(procs)
    waves: list[list[BaseEdgeProcessor]] = []

    while remaining:
        wave = [p for p in remaining if set(p.consumes).issubset(scheduled_kinds)]
        if not wave:
            offenders = sorted(p.edge_kind for p in remaining)
            raise DagError(
                f"cycle detected in edge-processor DAG; offending kinds: "
                f"{offenders!r}"
            )
        for p in wave:
            scheduled_kinds.add(p.edge_kind)
        waves.append(wave)
        scheduled = {id(p) for p in wave}
        remaining = [p for p in remaining if id(p) not in scheduled]

    return waves


def format_dag_summary(
    waves: Sequence[Sequence[BaseEdgeProcessor]],
    *,
    inline_threshold: int | None = None,
) -> str:
    """Render *waves* as a human-readable summary suitable for logging.

    Each wave gets a header line (``Wave N — K processor(s)``) followed
    by one line per processor naming the edge kind it emits and, if it
    has any, the kinds it consumes. Processors are sorted alphabetically
    within a wave so the output is stable across runs and easy to scan.

    *inline_threshold* defaults to ``None`` (no truncation — show every
    processor in every wave). Pass an integer to keep the legacy
    head/tail compact view for waves wider than that; tests that want
    to assert the truncation behaviour pass it explicitly.

    Returned as a single multi-line string with no trailing newline so
    the caller can pass it to ``logger.info``.
    """
    if not waves:
        return "Edge processor DAG: (empty)"

    total = sum(len(w) for w in waves)
    lines: list[str] = [
        f"Edge processor DAG: {total} processor(s) in {len(waves)} wave(s)",
    ]

    for idx, wave in enumerate(waves):
        suffix = " (wave 0: no edge dependencies)" if idx == 0 else ""
        lines.append(f"  Wave {idx} — {len(wave)} processor(s){suffix}:")
        sorted_wave = sorted(wave, key=lambda p: str(p.edge_kind))
        if inline_threshold is None or len(wave) <= inline_threshold:
            for p in sorted_wave:
                lines.append(_format_processor_row(p))
        else:
            # Compact view for callers that explicitly opt in via
            # ``inline_threshold=N``: show first three + last two by
            # edge kind so the wave's character is recognisable without
            # scrolling.
            head = sorted_wave[:3]
            tail = sorted_wave[-2:] if len(wave) > 5 else []
            for p in head:
                lines.append(f"      {p.edge_kind}")
            if tail:
                lines.append(f"      … {len(wave) - 5} more …")
                for p in tail:
                    lines.append(f"      {p.edge_kind}")

    return "\n".join(lines)


def _format_processor_row(p: BaseEdgeProcessor) -> str:
    """One line per processor, including its consumes if non-empty."""
    if not p.consumes:
        return f"      {p.edge_kind}"
    deps = ", ".join(sorted(p.consumes))
    return f"      {p.edge_kind}  <-  {deps}"


__all__ = ["DagError", "compute_waves", "format_dag_summary"]
