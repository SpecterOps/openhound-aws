from collections.abc import Iterator
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import BaseAsset  # type: ignore[import-untyped]
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description="AWS region metadata asset, collected as support data for regional AWS resources.",
)
class AWSRegion(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    region_name: str = Field(alias="RegionName")
    endpoint: str | None = Field(alias="Endpoint", default=None)
    opt_in_status: str | None = Field(alias="OptInStatus", default=None)

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
