"""Output-only encoding of node ids / edge endpoints for BloodHound.

AWSHound uses the raw AWS ARN as a node's unique ``id`` (and as an edge's
``start``/``end`` match value). BloodHound cannot use a colon in the unique
id field, so at the *terminal* serialization step — the moment the final
OpenGraph JSON is written — every node ``id`` and edge endpoint ``value``
has its colons replaced with :data:`ID_DELIMITER`.

This transform is applied ONLY when emitting the final ``output.json``. The
in-pipeline ARNs (collector data, per-account shards, the DuckDB edge table,
``edges.consolidated.ndjson``) stay colon-delimited, because edge processors
match on the real ARN format — account-prefix ``startswith`` checks and
cross-wave joins all assume ``arn:aws:...``. Rewriting earlier would silently
break edge computation.

The same encoding is applied to node ids and to edge endpoints, so an edge
still resolves to its node after the swap. The real ARN remains recoverable
from each node's ``arn`` property, which is left untouched.

Uniqueness is not a concern: the id is only an identity key for BloodHound's
pathing, and the resource-name character sets that survive into node ids do
not structurally collide with a swapped separator.
"""

from __future__ import annotations

import json
from typing import Any

#: Replacement for the colon in output node ids / edge endpoint values.
ID_DELIMITER = "_"


def encode_id(node_id: str) -> str:
    """Return *node_id* with every colon replaced by :data:`ID_DELIMITER`."""
    return node_id.replace(":", ID_DELIMITER)


# ---------------------------------------------------------------------- #
# Dict form — used by the legacy in-memory export path (``Node.to_dict`` /  #
# ``Edge.to_dict`` outputs). Mutates and returns the dict; the dicts are    #
# fresh ``to_dict`` copies, so in-place mutation is safe.                   #
# ---------------------------------------------------------------------- #


def encode_node_dict(node: dict[str, Any]) -> dict[str, Any]:
    """Encode the ``id`` of a serialized node dict in place."""
    node_id = node.get("id")
    if isinstance(node_id, str):
        node["id"] = encode_id(node_id)
    return node


def encode_edge_dict(edge: dict[str, Any]) -> dict[str, Any]:
    """Encode the ``start``/``end`` endpoint values of a serialized edge dict."""
    for endpoint in ("start", "end"):
        ep = edge.get(endpoint)
        if isinstance(ep, dict):
            value = ep.get("value")
            if isinstance(value, str):
                ep["value"] = encode_id(value)
    return edge


# ---------------------------------------------------------------------- #
# String form — used by the production runner / workdir export paths, which #
# splice pre-serialized NDJSON lines verbatim. We rewrite only the id /      #
# endpoint value spans in place (no full JSON round-trip) to preserve the    #
# verbatim-splice speed-up at multi-million-node/edge scale, falling back to #
# a parse-and-re-dump only if the expected shape isn't found.                #
# ---------------------------------------------------------------------- #


def encode_node_line(line: str) -> str:
    """Encode the ``id`` value of a serialized node JSON line.

    Node lines are emitted as ``json.dumps(node.to_dict())`` with ``id``
    first::

        {"id": "<arn>", "kinds": [...], "properties": {...}}

    Only the ``id`` value's colons are rewritten; the rest of the object
    (including any ``arn`` property) is left byte-for-byte intact. ARNs
    contain no ``"`` so the value ends at the next quote.
    """
    prefix = '{"id": "'
    if line.startswith(prefix):
        end = line.find('"', len(prefix))
        if end != -1:
            value = line[len(prefix):end]
            return prefix + encode_id(value) + line[end:]
    return _encode_line_slow(line, encode_node_dict)


def encode_edge_line(line: str) -> str:
    """Encode the ``start``/``end`` endpoint values of a serialized edge JSON line.

    Edge lines come from :func:`awshound.runtime.builder._stream_table_to_ndjson`,
    which hand-assembles a compact, fixed shape::

        {"kind":...,"start":{"value":"<arn>","match_by":"id"},"end":{"value":"<arn>",...}...}

    Only the two endpoint value spans are rewritten; ``kind`` and
    ``properties`` are left intact. ARNs contain no ``"`` so each value
    ends at the next quote.
    """
    out = line
    for marker in ('"start":{"value":"', '"end":{"value":"'):
        i = out.find(marker)
        if i == -1:
            return _encode_line_slow(line, encode_edge_dict)
        start = i + len(marker)
        end = out.find('"', start)
        if end == -1:
            return _encode_line_slow(line, encode_edge_dict)
        out = out[:start] + encode_id(out[start:end]) + out[end:]
    return out


def _encode_line_slow(line: str, encoder: Any) -> str:
    """Parse, encode via *encoder*, and re-dump — fallback for shape drift."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return line
    encoder(obj)
    return json.dumps(obj)
