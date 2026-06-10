"""Streaming writer for BloodHound OpenGraph JSON output.

Avoids materialising the full graph dict and full JSON string at export
time. Iterates nodes and edges, writing each as a JSON object to the
output stream, with bracket/comma scaffolding around them.

The writer is decoupled from any in-memory graph representation: it
consumes plain dict iterables (typically ``Node.to_dict()`` /
``Edge.to_dict()`` outputs, or dicts loaded line-by-line from NDJSON
shards). Future steps (8/9) wire the source straight from disk shards
without ever populating an in-memory ``OpenGraph``.
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, TextIO


@contextlib.contextmanager
def _open_text_output(path: Path) -> Iterator[TextIO]:
    """Open *path* as a UTF-8 text stream, compressing on the fly by suffix.

    * ``.zip`` — a ZIP archive holding a single JSON entry (entry name is the
      output filename minus ``.zip``, with ``.json`` ensured).
    * ``.gz``  — a gzip stream.
    * anything else — a plain text file (the legacy behaviour).

    All three write incrementally to disk: the caller streams the JSON envelope
    object-by-object, the compressor flushes deflated blocks as it goes, so a
    multi-GB (up to tens-of-GB) graph never sits in memory *or* on disk
    uncompressed. ZIP64 is enabled so entries past 4 GB are fine.
    """
    suffix = path.suffix.lower()
    if suffix == ".zip":
        entry_name = path.name[: -len(".zip")]
        if not entry_name.endswith(".json"):
            entry_name += ".json"
        # The ZipFile + entry are seekable-file-backed, so zipfile streams the
        # deflate output and only seeks back to patch the CRC/size header at
        # close — no buffering of the whole entry.
        with (
            zipfile.ZipFile(
                path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6,
                allowZip64=True,
            ) as zf,
            zf.open(entry_name, "w") as raw,
            io.TextIOWrapper(raw, encoding="utf-8") as text,
        ):
            yield text
    elif suffix == ".gz":
        with gzip.open(path, "wt", encoding="utf-8", compresslevel=6) as text:
            yield text
    else:
        with path.open("w", encoding="utf-8") as text:
            yield text


def stream_graph_to_file(
    path: str | Path,
    *,
    nodes: Iterable[dict[str, Any] | str],
    edges: Iterable[dict[str, Any] | str],
    source_kind: str | None = "awshound",
    include_metadata: bool = True,
    indent: int | None = 2,
) -> None:
    """Write the BloodHound OpenGraph JSON envelope to *path*.

    *nodes* and *edges* are iterables of either:

    * pre-serialised dicts (typically ``Node.to_dict()`` / ``Edge.to_dict()``
      outputs) — used by the legacy in-memory ``OpenGraph`` export path; or
    * pre-serialised JSON object strings — one complete JSON object per
      item, no surrounding whitespace. Used by the production runner-mode
      export path, which reads lines straight from NDJSON shards
      (``nodes/*.ndjson`` / ``edges.consolidated.ndjson``) that already
      hold the exact JSON shape the final document needs. Splicing the
      strings verbatim avoids a full ``json.loads`` + ``json.dumps``
      round-trip per item, which dominates export wall-clock at
      multi-million-edge scale.

    Items in a single iterable may freely mix the two forms; each is
    detected at write time by ``isinstance(item, str)``.

    Args:
        path: Destination file path. Parent directories are created. A
            ``.zip`` or ``.gz`` suffix transparently streams a compressed
            file to disk (the content is the same JSON); any other suffix
            writes plain JSON. See :func:`_open_text_output`.
        nodes: Iterable of node dicts or pre-serialised JSON strings.
        edges: Iterable of edge dicts or pre-serialised JSON strings.
        source_kind: ``metadata.source_kind`` value to embed. Defaults to
            ``"awshound"``. ``None`` suppresses the metadata block (same
            effect as ``include_metadata=False``).
        include_metadata: When False, omit the ``metadata`` block.
        indent: When ``2`` (default), emit a multi-line JSON document
            with one node/edge per line. When ``None``, emit a compact
            single-line document. Other integer values behave like
            ``indent=2``.

    Output shape (with ``indent=2``)::

        {
          "graph": {
            "nodes": [
              {<node>},
              {<node>}
            ],
            "edges": [
              {<edge>}
            ]
          },
          "metadata": {
            "source_kind": "awshound"
          }
        }
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    emit_metadata = include_metadata and source_kind is not None

    # Compression (if any) is chosen by ``path``'s suffix and streamed to disk;
    # see :func:`_open_text_output`. The inner writers are oblivious — they just
    # write strings to the text stream.
    with _open_text_output(path) as fp:
        if indent is None:
            _write_compact(fp, nodes=nodes, edges=edges,
                           source_kind=source_kind, emit_metadata=emit_metadata)
        else:
            _write_indented(fp, nodes=nodes, edges=edges,
                            source_kind=source_kind, emit_metadata=emit_metadata)


# ---------------------------------------------------------------------- #
# Internal: writers                                                       #
# ---------------------------------------------------------------------- #


def _write_compact(
    fp: TextIO,
    *,
    nodes: Iterable[dict[str, Any]],
    edges: Iterable[dict[str, Any]],
    source_kind: str | None,
    emit_metadata: bool,
) -> None:
    """Emit the envelope on a single line."""
    fp.write('{"graph":{"nodes":[')
    _write_array_items_compact(fp, nodes)
    fp.write('],"edges":[')
    _write_array_items_compact(fp, edges)
    fp.write("]}")
    if emit_metadata:
        meta_json = json.dumps({"source_kind": source_kind}, indent=None,
                               separators=(",", ":"))
        fp.write(',"metadata":')
        fp.write(meta_json)
    fp.write("}")


def _write_indented(
    fp: TextIO,
    *,
    nodes: Iterable[dict[str, Any]],
    edges: Iterable[dict[str, Any]],
    source_kind: str | None,
    emit_metadata: bool,
) -> None:
    """Emit the envelope with 2-space indentation and one item per line.

    Inner objects are written compactly (one line each) since per-item
    pretty-printing would balloon output size for multi-million-edge
    graphs.
    """
    fp.write("{\n")
    fp.write('  "graph": {\n')

    fp.write('    "nodes": [')
    nodes_written = _write_array_items_indented(fp, nodes, item_indent="      ")
    if nodes_written:
        fp.write("\n    ")
    fp.write("],\n")

    fp.write('    "edges": [')
    edges_written = _write_array_items_indented(fp, edges, item_indent="      ")
    if edges_written:
        fp.write("\n    ")
    fp.write("]\n")

    fp.write("  }")

    if emit_metadata:
        fp.write(",\n")
        fp.write('  "metadata": {\n')
        # Use json.dumps for the source_kind value so strings are escaped.
        fp.write('    "source_kind": ')
        fp.write(json.dumps(source_kind))
        fp.write("\n  }")

    fp.write("\n}\n")


def _write_array_items_compact(
    fp: TextIO, items: Iterable[dict[str, Any] | str],
) -> int:
    """Write *items* as a comma-separated compact JSON array body.

    The caller is responsible for the surrounding ``[`` and ``]``.
    Returns the number of items written.

    Pre-serialised items (``str``) are spliced verbatim — they're
    expected to already be valid JSON object literals with no leading
    or trailing whitespace. The compact branch doesn't pretty-print the
    items themselves, so the splice is byte-exact regardless of which
    separator profile the producer used.
    """
    count = 0
    for item in items:
        if count > 0:
            fp.write(",")
        if isinstance(item, str):
            fp.write(item)
        else:
            fp.write(json.dumps(item, indent=None, separators=(",", ":")))
        count += 1
    return count


def _write_array_items_indented(
    fp: TextIO, items: Iterable[dict[str, Any] | str], *, item_indent: str
) -> int:
    """Write *items* as a comma-separated indented JSON array body.

    One item per line, prefixed by *item_indent*. The caller is
    responsible for the surrounding ``[`` and ``]`` plus the trailing
    newline / closing-bracket indent. Returns the number of items written.

    Pre-serialised items (``str``) are spliced verbatim. NDJSON shards
    in this project are written with ``json.dumps`` default separators
    (``", "`` / ``": "``), which is the same profile this indented path
    would have produced anyway — so the on-disk shape stays byte-stable.
    """
    count = 0
    for item in items:
        if count == 0:
            fp.write("\n")
        else:
            fp.write(",\n")
        fp.write(item_indent)
        if isinstance(item, str):
            fp.write(item)
        else:
            # Compact one-liner per item -- pretty-printing each node/edge
            # would bloat output by 5-10x at no readability benefit.
            fp.write(json.dumps(item, indent=None, separators=(", ", ": ")))
        count += 1
    return count
