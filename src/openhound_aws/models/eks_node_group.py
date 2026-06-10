from collections.abc import Iterator
from typing import Any

from openhound.core.asset import BaseAsset
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description=(
        "AWS EKS managed node group asset wrapping the raw describe_nodegroup "
        "response. Collected as engine input for EKS node-group nodes and "
        "PassRole composites; emits no graph entities directly."
    ),
)
class EKSNodeGroup(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    arn: str | None = Field(alias="Arn", default=None)
    node_group: dict[str, Any] = Field(alias="NodeGroup")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
