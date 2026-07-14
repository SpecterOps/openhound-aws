from dataclasses import dataclass, field

from openhound.core.models.entries_dataclass import (
    ConditionalEdgePath,
    Edge,
    EdgePath,
    EdgeProperties,
    PropertyMatch,
)
from openhound.core.models.entries_dataclass import Node as BaseNode
from openhound.core.models.entries_dataclass import NodeProperties as BaseProperties

from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk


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
    """Properties describing conditions on an effective permission.

    Attributes:
        arn: The unique AWS Resource Name (ARN)
        aws_account_id: The AWS account ID of the resource.
        aws_region: The AWS region of the resource.
        created_at: Created date/timestamp.
    """

    arn: str | None
    aws_account_id: str | None
    aws_region: str | None
    environmentid: str
    created_at: str | None


@dataclass
class PermissionEdgeProperties(EdgeProperties):
    """Properties describing conditions on an effective permission.

    Attributes:
        conditions: JSON-encoded unresolved condition evidence.
        has_conditions: Whether unresolved condition evidence is present.
    """

    conditions: str = ""
    has_conditions: bool = False


@dataclass
class AWSNode(BaseNode):
    properties: NodeProperties
    id: str = field(init=False)

    @staticmethod
    def guid(name: str, node_type: str, account_id: str, scope: str) -> str:
        return BaseNode.guid(name, node_type, account_id, scope)

    def __post_init__(self):
        name = self.properties.arn if self.properties.arn else self.properties.name
        self.id = self.guid(
            name,
            self.kinds[0],
            account_id=self.properties.aws_account_id,
            scope=self.properties.aws_region,
        )
