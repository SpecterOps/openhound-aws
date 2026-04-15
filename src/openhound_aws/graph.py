from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from enum import Enum
from openhound.core.models.entries_dataclass import (
    Node as BaseNode,
    NodeProperties as BaseProperties,
    Edge,
    EdgePath,
    EdgeProperties,
)


class NodeTypes(str, Enum):
    AWSUser = "AWSUser"
    AWSGroup = "AWSGroup"
    AWSRole = "AWSRole"
    AWSIdentityProvider = "AWSIdentityProvider"
    AWSEC2Instance = "AWSEC2Instance"
    AWSPolicy = "AWSPolicy"
    AWSInlinePolicy = "AWSInlinePolicy"
    AWSEKSCluster = "AWSEKSCluster"
    AWSResource = "AWSResource"


@dataclass
class NodeProperties(BaseProperties):
    arn: str | None
    aws_account_id: str | None
    aws_region: str | None
    # description: str | None
    created_at: str | None


@dataclass
class Node(BaseNode):
    properties: NodeProperties
    id: str = field(init=False)

    @staticmethod
    def guid(name: str, node_type: NodeTypes | str, account_id: str, scope: str) -> str:
        return BaseNode.guid(name, node_type, account_id, scope)

    def __post_init__(self):
        name = self.properties.arn if self.properties.arn else self.properties.name
        self.id = self.guid(
            name,
            self.kinds[0],
            account_id=self.properties.aws_account_id,
            scope=self.properties.aws_region,
        )
