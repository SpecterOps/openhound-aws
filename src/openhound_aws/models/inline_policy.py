from collections.abc import Iterator
from typing import Literal

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import BaseAsset  # type: ignore[import-untyped]
from pydantic import ConfigDict, Field

from openhound_aws.graph import Edge
from openhound_aws.main import app


@app.asset(
    description="Inline IAM policy support data for permission evaluation; documents remain on IAM principal nodes."
)
class InlinePolicy(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    entity_type: Literal["User", "Group", "Role"] = Field(alias="EntityType")
    entity_name: str = Field(alias="EntityName")
    entity_id: str = Field(alias="EntityId")
    entity_arn: str = Field(alias="EntityArn")
    policy_name: str = Field(alias="PolicyName")
    policy_document: dict = Field(alias="PolicyDocument")
    account_id: str = Field(alias="AccountId")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
