"""Discover every non-policy model list, including optional nested envelopes.

The registration fixtures exercise the real DLT wrappers. This companion matrix
exercises each declared nested validation site, even when a provider fixture has
no optional metadata. New element types require an explicit healthy sample.
"""

import json
import logging
from copy import deepcopy
from typing import get_args, get_origin

import pytest
from collection_registry_fixtures import ACCOUNTS, REGIONS
from pydantic import BaseModel, TypeAdapter
from test_collection_registry import REGISTRY, collect, model_for

from openhound_aws.collection_errors import (
    CollectionFailures,
    CollectionScope,
    bind_scope,
)
from openhound_aws.collection_execution import validate_collection_model

# These documents are indivisible, including default-version interpretation.
INDIVISIBLE = {
    "policy_version_list",
    "policy",
    "policy_document",
    "document",
    "assume_role_policy_document",
}
# Explicit samples for optional fields absent from inventory fixtures. Existing
# required list items come directly from the synthetic registration fixtures.
SAMPLES = {
    "CloudFormationTags": {"Key": "tag", "Value": "healthy"},
    "EC2InstanceTags": {"Key": "tag", "Value": "healthy"},
    "AADTags": {"Key": "tag", "Value": "healthy"},
    "UserTags": {"Key": "tag", "Value": "healthy"},
    "RoleTags": {"Key": "tag", "Value": "healthy"},
    "SAMLProviderTags": {"Key": "tag", "Value": "healthy"},
    "OIDCProviderTags": {"Key": "tag", "Value": "healthy"},
    "BucketTags": {"Key": "tag", "Value": "healthy"},
    "SSMParameterTags": {"Key": "tag", "Value": "healthy"},
    "InstanceProfileReference": {
        "Arn": "arn:aws:iam::111111111111:instance-profile/healthy"
    },
    "AccessPolicy": {
        "policyArn": "arn:aws:eks::aws:cluster-access-policy/healthy",
        "accessScope": {"type": "namespace", "namespaces": []},
    },
    "ResourceProperties": {
        "Name": "healthy",
        "LastReportedAt": "2026-01-01T00:00:00Z",
        "Data": [],
    },
    "PropertiesData": {"Key": "key", "Value": "healthy"},
}


def paths(model, prefix=()):
    for name, field in model.model_fields.items():
        if name in INDIVISIBLE or name == "unknown_attributes":
            continue
        variants = (field.annotation, *get_args(field.annotation))
        key = field.alias or name
        sequence = next((a for a in variants if get_origin(a) is list), None)
        envelope = next(
            (a for a in variants if isinstance(a, type) and issubclass(a, BaseModel)),
            None,
        )
        if sequence:
            element = get_args(sequence)[0]
            path = (*prefix, (key, element))
            yield path
            if isinstance(element, type) and issubclass(element, BaseModel):
                yield from paths(element, path)
        elif envelope:
            yield from paths(envelope, (*prefix, (key, None)))


SITES = [(name, path) for name, r in REGISTRY.items() for path in paths(model_for(r))]


def sample(element, existing):
    if existing:
        return deepcopy(existing[0])
    if element is str:
        return "healthy"
    if element is dict or get_origin(element) is dict:
        return {"Value": "healthy"}
    assert element.__name__ in SAMPLES, f"Missing nested fixture for {element}"
    return deepcopy(SAMPLES[element.__name__])


@pytest.mark.parametrize(
    "name,path", SITES, ids=[n + ":" + ".".join(k for k, _ in p) for n, p in SITES]
)
def test_every_nested_list_retains_healthy_members(name, path, caplog):
    rows, _ = collect(name, ACCOUNTS[0], REGIONS[0], failures=CollectionFailures())
    row = rows[0]
    raw = (
        row.model_dump(mode="json", by_alias=True)
        if hasattr(row, "model_dump")
        else deepcopy(row)
    )
    current = raw
    for key, element in path[:-1]:
        if element is None:
            if current.get(key) is None:
                current[key] = {}
            current = current[key]
        else:
            child = sample(element, current.get(key))
            current[key] = [child]
            current = child
    key, element = path[-1]
    good = sample(element, current.get(key))
    TypeAdapter(element).validate_python(good)  # Fixture errors never qualify as red.
    bad = (
        {"secret": "synthetic-secret-nested"}
        if element is str
        else "synthetic-secret-nested"
    )
    current[key] = [deepcopy(good), bad, deepcopy(good)]
    failures = CollectionFailures()
    with (
        caplog.at_level(logging.INFO),
        bind_scope(
            CollectionScope(
                failures=failures,
                account=ACCOUNTS[0],
                region=REGIONS[0],
                resource="known-parent",
            )
        ),
    ):
        validated, result = validate_collection_model(model_for(REGISTRY[name]), raw)
    for key, element in path[:-1]:
        result = result[key] if element is None else result[key][0]
    assert result[path[-1][0]] == [good, good]
    assert sum(failures.calls.values()) == 1
    assert all(k[2:4] == (ACCOUNTS[0], REGIONS[0]) for k in failures.calls)
    assert "synthetic-secret" not in caplog.text
    assert "synthetic-secret" not in json.dumps(validated.model_dump(mode="json"))
    assert all(r.exc_info is None for r in caplog.records)
    if hasattr(validated, "collection_partial"):
        assert validated.collection_partial and validated.unknown_attributes
