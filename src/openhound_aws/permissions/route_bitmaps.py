"""Portable Roaring encoding for sparse conversion route partitions."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from typing import cast

from pyroaring import BitMap

ROUTE_BITMAP_CODEC = "roaring32"
ROUTE_BITMAP_VERSION = 1

type RouteDimension = tuple[int, int, int, int]
type DecodedRoute = tuple[int, int, int, int, int]


def encode_principal_route_maps(
    action_ids: Collection[int],
    principal_ids: Collection[int],
    evaluation_target_ids: Collection[int],
    output_resource_ids: Collection[int],
    flags: Collection[int],
) -> tuple[list[dict[str, int]], list[dict[str, object]]]:
    """Factor exact routes into local dimensions and principal bitmap maps."""
    dimensions: list[dict[str, int]] = []
    dimension_ids: dict[RouteDimension, int] = {}
    principal_dimensions: dict[int, list[int]] = defaultdict(list)
    seen_principal_dimensions: set[tuple[int, int]] = set()
    for action_id, principal_id, target_id, resource_id, route_flags in zip(
        action_ids,
        principal_ids,
        evaluation_target_ids,
        output_resource_ids,
        flags,
        strict=True,
    ):
        dimension = (
            int(action_id),
            int(target_id),
            int(resource_id),
            int(route_flags),
        )
        dimension_id = dimension_ids.get(dimension)
        if dimension_id is None:
            dimension_id = len(dimensions)
            dimension_ids[dimension] = dimension_id
            dimensions.append(
                {
                    "action_id": dimension[0],
                    "evaluation_target_id": dimension[1],
                    "output_resource_id": dimension[2],
                    "flags": dimension[3],
                }
            )
        principal_dimension = int(principal_id), dimension_id
        if principal_dimension in seen_principal_dimensions:
            raise ValueError(
                "duplicate principal/route dimension cannot be stored in a bitmap"
            )
        seen_principal_dimensions.add(principal_dimension)
        principal_dimensions[int(principal_id)].append(dimension_id)

    maps: list[dict[str, object]] = []
    for principal_id, ids in sorted(principal_dimensions.items()):
        bitmap = BitMap(ids)
        maps.append(
            {
                "principal_id": principal_id,
                "cardinality": len(bitmap),
                "route_dimension_ids": bitmap.serialize(),
            }
        )
    return dimensions, maps


def deserialize_route_bitmap(
    codec: str,
    version: int,
    cardinality: int,
    payload: bytes,
) -> BitMap:
    """Validate and deserialize one persisted route-dimension bitmap."""
    if codec != ROUTE_BITMAP_CODEC or version != ROUTE_BITMAP_VERSION:
        raise RuntimeError(f"Unsupported route bitmap format: {codec}/{version}")
    try:
        bitmap = BitMap.deserialize(payload)
    except (ValueError, RuntimeError) as exc:
        raise RuntimeError("Invalid serialized route bitmap") from exc
    if len(bitmap) != cardinality:
        raise RuntimeError(
            "Route bitmap cardinality mismatch: "
            f"expected {cardinality}, decoded {len(bitmap)}"
        )
    return bitmap


def deserialize_route_outcomes(
    codec: str,
    version: int,
    route_count: int,
    definite_payload: bytes,
    fallback_payload: bytes,
) -> tuple[BitMap, BitMap]:
    """Deserialize disjoint authorization outcomes for one route partition."""
    if codec != ROUTE_BITMAP_CODEC or version != ROUTE_BITMAP_VERSION:
        raise RuntimeError(f"Unsupported route bitmap format: {codec}/{version}")
    try:
        definite = BitMap.deserialize(definite_payload)
        fallback = BitMap.deserialize(fallback_payload)
    except (ValueError, RuntimeError) as exc:
        raise RuntimeError("Invalid serialized route outcome bitmap") from exc
    if definite & fallback:
        raise RuntimeError("Route outcome bitmaps overlap")
    if definite and definite.max() >= route_count:
        raise RuntimeError("Definite route outcome references a missing route")
    if fallback and fallback.max() >= route_count:
        raise RuntimeError("Fallback route outcome references a missing route")
    return definite, fallback


def decode_principal_route_maps(
    codec: str,
    version: int,
    dimensions: Sequence[Mapping[str, int]],
    principal_maps: Iterable[Mapping[str, object]],
    included_principal_ids: Collection[int] | None = None,
) -> Iterator[DecodedRoute]:
    """Yield exact route tuples from one join-free partition row."""
    for principal_map in principal_maps:
        principal_id = int(cast(int, principal_map["principal_id"]))
        if (
            included_principal_ids is not None
            and principal_id not in included_principal_ids
        ):
            continue
        bitmap = deserialize_route_bitmap(
            codec,
            version,
            int(cast(int, principal_map["cardinality"])),
            bytes(cast(bytes, principal_map["route_dimension_ids"])),
        )
        for dimension_id in bitmap:
            if dimension_id >= len(dimensions):
                raise RuntimeError(
                    "Route bitmap references missing dimension "
                    f"{dimension_id} of {len(dimensions)}"
                )
            dimension = dimensions[dimension_id]
            yield (
                int(dimension["action_id"]),
                principal_id,
                int(dimension["evaluation_target_id"]),
                int(dimension["output_resource_id"]),
                int(dimension["flags"]),
            )
