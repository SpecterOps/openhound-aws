"""Read completeness metadata retained in collection rows and graph nodes."""

from pydantic import BaseModel, ConfigDict, Field


class ReadStatus(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    collection_partial: bool = Field(
        alias="CollectionPartial", default=False, exclude_if=lambda v: not v
    )
    collection_errors: str = Field(
        alias="CollectionErrors", default="[]", exclude_if=lambda v: v == "[]"
    )
    unknown_attributes: list[str] = Field(
        alias="UnknownAttributes", default_factory=list, exclude_if=lambda v: not v
    )

    @property
    def read_status_properties(self) -> dict:
        return {
            "collection_errors": self.collection_errors,
            "unknown_attributes": self.unknown_attributes,
            "collection_partial": bool(self.unknown_attributes),
        }
