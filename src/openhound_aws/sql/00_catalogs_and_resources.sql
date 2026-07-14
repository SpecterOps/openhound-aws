-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TABLE __SCHEMA__.action_catalog AS
        SELECT alias AS action, service
        FROM read_json_auto('__AWS_ACTIONS_PATH__');

CREATE OR REPLACE TABLE __SCHEMA__.action_resource_types AS
        SELECT action, resource_type
        FROM read_json_auto('__AWS_TYPES_PATH__'),
             UNNEST(resource_types) AS types(resource_type);
