from dataclasses import dataclass, field

from openhound.core.models.entries_dataclass import (
    ConditionalEdgePath,
    Edge,
    EdgePath,
    EdgeProperties,
    PropertyMatch,
)
from openhound.core.models.entries_dataclass import (
    Node as BaseNode,
)
from openhound.core.models.entries_dataclass import (
    NodeProperties as BaseProperties,
)

from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk

__all__ = [
    "AWSNode",
    "ConditionalEdgePath",
    "Edge",
    "EdgePath",
    "EdgeProperties",
    "NodeProperties",
    "PropertyMatch",
    "account_contains",
    "account_node_id",
]


def account_node_id(account_id: str | None) -> str:
    account_id = account_id or "unknown"
    return BaseNode.guid(account_id, nk.ACCOUNT, account_id, "global")


def account_contains(node: "AWSNode") -> Edge:
    return Edge(
        kind=ek.CONTAINS,
        start=ConditionalEdgePath(
            kind=nk.ACCOUNT,
            property_matchers=[
                PropertyMatch(key="account_id", value=node.properties.aws_account_id)
            ],
        ),
        end=EdgePath(value=node.id, match_by="id"),
    )


@dataclass
class NodeProperties(BaseProperties):
    arn: str | None
    aws_account_id: str | None
    aws_region: str | None
    environmentid: str
    created_at: str | None


@dataclass
class AWSNode(BaseNode):
    properties: NodeProperties
    id: str = field(init=False)

    @staticmethod
    def guid(name: str, node_type: str, account_id: str, scope: str) -> str:
        return BaseNode.guid(name, node_type, account_id, scope)

    def __post_init__(self):
        name = self.properties.name
        self.id = self.properties.arn if self.properties.arn else self.guid(
            name,
            self.kinds[0],
            account_id=self.properties.aws_account_id,
            scope=self.properties.aws_region,
        )
