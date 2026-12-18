import pytest
from openhound.core.models.entries import EdgeProperties as PydanticEdgeProperties
from openhound.core.models.entries_dataclass import (
    EdgeProperties as DataclassEdgeProperties,
)


@pytest.mark.parametrize("model", [PydanticEdgeProperties, DataclassEdgeProperties])
@pytest.mark.parametrize("value", [True, False])
def test_core_edge_properties_preserve_explicit_traversable(model, value: bool) -> None:
    assert model(traversable=value).traversable is value


@pytest.mark.parametrize("model", [PydanticEdgeProperties, DataclassEdgeProperties])
def test_core_edge_properties_default_traversable_to_none(model) -> None:
    assert model().traversable is None
