from collections.abc import Iterator
from typing import Any

from openhound.core.asset import BaseAsset
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description=(
        "EKS Pod Identity association asset wrapping the raw "
        "describe_pod_identity_association response. Collected as engine "
        "input for Pod Identity trust edges; emits no graph entities directly."
    ),
)
class EKSPodIdentity(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    association: dict[str, Any] = Field(alias="Association")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
