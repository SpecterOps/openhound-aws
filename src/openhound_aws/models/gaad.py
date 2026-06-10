from collections.abc import Iterator

from openhound.core.asset import BaseAsset
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description=(
        "IAM account authorization details (GAAD) asset, one row per account. "
        "Collected as the authoritative IAM snapshot consumed by the awshound "
        "policy-evaluation engine during preprocessing; emits no graph entities itself."
    ),
)
class Gaad(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    user_detail_list: list = Field(alias="UserDetailList", default_factory=list)
    group_detail_list: list = Field(alias="GroupDetailList", default_factory=list)
    role_detail_list: list = Field(alias="RoleDetailList", default_factory=list)
    policies: list = Field(alias="Policies", default_factory=list)

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
