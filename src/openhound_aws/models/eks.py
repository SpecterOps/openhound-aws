from collections.abc import Iterator
from typing import Any

from openhound.core.asset import BaseAsset
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description=(
        "AWS EKS cluster asset wrapping the raw describe_cluster response. "
        "Collected as engine input for EKS cluster nodes, access edges, and "
        "IRSA/Pod Identity trust resolution; emits no graph entities directly."
    ),
)
class EKSCluster(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    arn: str | None = Field(alias="Arn", default=None)
    cluster: dict[str, Any] = Field(alias="Cluster")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()


@app.asset(
    description=(
        "AWS EKS access entry asset wrapping the raw describe_access_entry "
        "response plus its associated access policies. Engine input only."
    ),
)
class EKSAccessEntry(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    access_entry: dict[str, Any] = Field(alias="AccessEntry")
    access_policies: list[dict[str, Any]] = Field(
        alias="AccessPolicies", default_factory=list
    )

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
