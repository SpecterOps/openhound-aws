from dataclasses import dataclass

from . import edges as ek


@dataclass(frozen=True)
class DerivedEdgeDefinition:
    kind: str
    resource_type: str
    source_kind: str


KMS_CREATE = DerivedEdgeDefinition(
    kind=ek.CAN_SELF_GRANT_KMS_OPS,
    resource_type="kms:key",
    source_kind=ek.CAN_CREATE_KMS_GRANT,
)


DERIVED_EDGE_DEFINITIONS = (KMS_CREATE,)
