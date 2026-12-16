import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Final

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    ConditionalEdgePath,
    EdgePath,
)
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    Node as BaseNode,
)
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    NodeProperties as BaseProperties,
)

from openhound_aws.kinds import edges as ek

AWS_SOURCE_KIND: Final = "AWS"

TRAVERSABLE_EDGE_METADATA = json.loads(
    files("openhound_aws")
    .joinpath("data/traversable_edge_metadata.json")
    .read_text(encoding="utf-8")
)


@dataclass
class EdgeProperties:
    """Properties shared by AWS edges.

    Attributes:
        composed: Whether the edge combines multiple permissions.
        is_traversable: Whether BloodHound may traverse the edge in a path.
        required_edges: Prerequisite edge kinds for a composite edge.
    """

    composed: bool = field(default=False, kw_only=True)
    is_traversable: bool = field(default=False, kw_only=True)
    required_edges: list[str] = field(default_factory=list, kw_only=True)


@dataclass
class Edge:
    """OpenGraph edge using the AWS edge-property schema."""

    kind: str
    start: EdgePath | ConditionalEdgePath
    end: EdgePath | ConditionalEdgePath
    properties: EdgeProperties = field(default_factory=EdgeProperties)

    def __post_init__(self) -> None:
        """Attach prerequisite edge kinds to traversable edges."""
        if not self.properties.is_traversable:
            return

        metadata = TRAVERSABLE_EDGE_METADATA.get(self.kind)
        if metadata is None:
            return

        self.properties.required_edges = list(metadata["required_edges"])


def account_arn(account_id: str | None) -> str:
    account_id = account_id or "unknown"
    return f"arn:aws:iam::{account_id}:root"


def account_node_id(account_id: str | None) -> str:
    return account_arn(account_id)


def account_contains(node: "AWSNode") -> Iterator[Edge]:
    """Emit containment only for a resource distinct from its account."""
    if node.id == account_node_id(node.properties.account_id):
        return
    yield Edge(
        kind=ek.CONTAINS,
        start=EdgePath(
            value=account_node_id(node.properties.account_id), match_by="id"
        ),
        end=EdgePath(value=node.id, match_by="id"),
    )


@dataclass
class NodeProperties(BaseProperties):
    """Properties shared by AWS nodes.

    Attributes:
        arn: The unique AWS Resource Name (ARN)
        account_id: The AWS account ID of the resource.
        region: The AWS region of the resource.
        unknown_attributes: Attributes whose reads failed; empty values for these
            attributes must not be treated as evidence of absence.
        collection_errors: JSON read failures with ARN, operation and error code.
        collection_partial: Whether this node has recorded unread attributes.
    """

    arn: str | None
    account_id: str | None
    region: str | None
    environmentid: str
    unknown_attributes: list[str] = field(default_factory=list, kw_only=True)
    collection_errors: str = field(default="[]", kw_only=True)
    collection_partial: bool = field(default=False, kw_only=True)


@dataclass
class PermissionEdgeProperties(EdgeProperties):
    """Properties describing conditions on an effective permission.

    Attributes:
        composed: Whether the edge combines multiple permissions.
        is_traversable: Whether BloodHound may traverse the edge in a path.
        conditions: JSON-encoded unresolved condition evidence.
        has_conditions: Whether unresolved condition evidence is present.
        trust_policy_conditions: JSON-encoded unresolved role trust evidence.
        has_trust_policy_conditions: Whether role trust evidence is present.
        allow_sources: Policy statements that grant the permission.
        services: Services the target role already trusts.
        services_via_trust_rewrite: Services reachable after rewriting role trust.
        has_trust_rewrite_path: Whether at least one service requires rewritten trust.
        grantable_operations: JSON-encoded KMS operations a principal can grant itself.
        trusted_roles: JSON-encoded roles trusted by an AssumeRole edge.
        methods: JSON-encoded PassRole methods available to the principal.
        composite_components: JSON-encoded permissions used to derive this edge.
    """

    conditions: str = ""
    has_conditions: bool = False
    trust_policy_conditions: str = ""
    has_trust_policy_conditions: bool = False
    allow_sources: str = ""
    services: str = ""
    services_via_trust_rewrite: str = ""
    has_trust_rewrite_path: bool = False
    grantable_operations: str | None = None
    trusted_roles: str | None = None
    methods: str | None = None
    composite_components: str | None = None


@dataclass
class AWSNode(BaseNode):
    properties: NodeProperties
    id: str = field(init=False)

    @staticmethod
    def guid(name: str, node_type: str, account_id: str, scope: str) -> str:
        return BaseNode.guid(name, node_type, account_id, scope)

    def __post_init__(self):
        name = self.properties.name
        self.id = (
            self.properties.arn
            if self.properties.arn
            else self.guid(
                name,
                self.kinds[0],
                account_id=self.properties.account_id,
                scope=self.properties.region,
            )
        )
        # The app does not add a source kind to every node, because the shared
        # SAML nodes of openhound-saml-producer must carry exactly their own kind
        # and the SAML source kind (assert_conformant). Each AWS node adds its own.
        if AWS_SOURCE_KIND not in self.kinds:
            self.kinds = [*self.kinds, AWS_SOURCE_KIND]
