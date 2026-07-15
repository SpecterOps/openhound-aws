# Python Coding Standard

This standard captures the preferred Python style for OpenHound Python projects.
Follow the automated tools first, then apply the conventions below when choosing
code shape. The goal is direct, typed, locally readable code that keeps provider
data shape, graph shape, and collection orchestration easy to reason about.

## Automated Tools First

Use the project toolchain as the source of truth for mechanical style. Keep
dependencies in `pyproject.toml` and `uv.lock`; do not add ad hoc dependency
installation steps for local development.

```bash
uv sync --group dev
uv run ruff format .
uv run ruff check .
uv run mypy src
uv run pytest
```

Ruff handles formatting, import organization, and linting once configured. If a
style disagreement is mechanical, change the code or the shared tool
configuration instead of adding local exceptions.

Run mypy before review. New code should be typed enough that mypy can follow the
important data flow. Use `# type: ignore[code]` only when an external library has
incomplete or incorrect typing, and include a short reason.

```python
session = boto3.session.Session(  # type: ignore[attr-defined]  # boto3 stubs omit Session
    profile_name=profile_name,
    region_name=region_name,
)
```

## Project Layout

Use the `src/` layout. Keep module responsibilities narrow:

- `main.py` wires OpenHound app hooks and command entry points.
- `source.py` defines DLT sources, resources, transformers, and AWS API
  orchestration.
- `models/` contains Pydantic input models and OpenHound asset classes.
- `graph.py` contains shared graph dataclasses, edge path helpers, and node ID
  helpers.
- `kinds/` contains graph node and edge kind constants.
- `lookup.py` and `transforms.py` contain preprocessing lookup state and DuckDB
  transforms.

When adding a new AWS service, add service-specific asset models under
`models/`, export them from `models/__init__.py`, wire collection in
`source.py`, and add node or edge kind constants only when a new graph kind is
actually emitted.

Keep import-time behavior declarative. Module imports may register OpenHound
assets through decorators, but they must not make AWS calls, mutate files, open
database connections, or depend on local credentials.

## Imports

Use one import block ordered as standard library, third-party libraries, then
first-party package imports. Separate each group with one blank line. Prefer
absolute first-party imports from `openhound_aws`; use relative imports in
package aggregator modules when they make exports clearer.

```python
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import AWSNode, Edge, NodeProperties
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
```

Import collection ABCs from `collections.abc`. Use built-in generics such as
`list[str]`, `dict[str, Any]`, and `tuple[str, int]`. Use `typing` only for
types that still require it, such as `Any`, `ClassVar`, `Literal`, `Protocol`,
or `TypedDict`.

Avoid local imports inside functions unless they break a real import cycle or
defer an expensive optional dependency. Do not import private names from another
module unless the modules are intentionally paired and the boundary is local.

## Naming

Use Python names for Python code and aliases for provider data. AWS response
keys stay in `Field(alias=...)` declarations or emitted DLT dictionaries; Python
attributes and local variables use `snake_case`.

```python
class S3BucketData(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str = Field(alias="Name")
    creation_date: datetime | None = Field(alias="CreationDate", default=None)
```

Use `PascalCase` for classes, `snake_case` for functions, methods, variables,
and attributes, and `UPPER_SNAKE_CASE` for constants. Common AWS abbreviations
such as `arn`, `iam`, `kms`, `s3`, and `ssm` may remain lowercase in Python
names.

Name booleans so the truth value reads naturally: `is_aws_managed`,
`has_policy`, `can_assume_role`, `should_collect_objects`. Name one record with
a singular noun and collections with plural nouns.

Use a leading underscore for helpers that are private to a module or asset.
Avoid exporting names from `__init__.py` unless they are part of the intended
package surface.

## Type Hints

Annotate new functions, methods, and properties. Resource and transformer
functions should type their inputs even when framework decorators determine the
runtime call shape.

```python
def _statement_values(statement: dict[str, Any], key: str) -> list[str]:
    value = statement.get(key)
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]
```

Do not use bare `dict`, `list`, `set`, or `tuple` in new annotations. Use
`dict[str, Any]` only at external boundaries where the provider payload is truly
open. Prefer a Pydantic model, dataclass, `TypedDict`, or explicit type alias
once a payload shape is known.

Use `T | None` instead of `Optional[T]`. Use `tuple[T, U]` instead of
`Tuple[T, U]`. Use `Iterator[Edge]` for generated edge collections and
`Iterator[dict[str, Any]]` for DLT functions that yield raw records.

Keep casts and ignores close to the external boundary that needs them. Do not
hide type uncertainty by widening internal values to `Any`.

## Pydantic Models

Use Pydantic models for external records, AWS API responses, and DLT table
schemas. Use dataclasses for graph output properties. Do not use dataclasses as
a substitute for validating provider payloads.

Put `model_config` first in each Pydantic model. Use
`ConfigDict(extra="allow", populate_by_name=True)` for AWS response models that
must tolerate newly added provider fields. Do not allow extra fields on strict
internal models unless the input is intentionally open-ended.

Required provider fields have no default. Optional provider fields use
`T | None` with `default=None`. Mutable collection fields use `default_factory`.

```python
class AADUser(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    user_name: str = Field(alias="UserName")
    user_id: str = Field(alias="UserId")
    arn: str = Field(alias="Arn")
    password_last_used: datetime | None = Field(
        alias="PasswordLastUsed",
        default=None,
    )
    group_list: list[str] = Field(alias="GroupList", default_factory=list)
```

Use `model_dump(by_alias=True)` when converting a Pydantic model back into a DLT
record that should preserve provider field names.

Use `@computed_field` only when the derived value should be part of model
serialization. Use a plain `@property` for graph helpers, expensive derived
values, or values used only by Python code.

Prefer field types, aliases, defaults, and small helper functions over custom
validators. Add validators only when a provider returns multiple valid shapes
that cannot be represented cleanly with standard types.

## OpenHound Assets and Graph Shape

One asset class should represent one graph concept or one support table. The
asset class name should match the concept it emits: `Account`, `Policy`,
`S3Bucket`, `CloudFormationStack`.

Keep the `@app.asset` decorator immediately above the asset class. Descriptions
should state what the asset emits, not how OpenHound works. Every `EdgeDef` in
the decorator should correspond to an edge the asset can actually emit.

Use a dataclass derived from `NodeProperties` when a node adds graph properties.

```python
@dataclass
class PolicyProperties(NodeProperties):
    is_aws_managed: bool
```

Build nodes in an `as_node` property and let `AWSNode` generate the node ID. Do
not manually assign node IDs outside shared graph helpers.

Use raw AWS ARNs as primary OpenGraph node IDs whenever the AWS resource has a
stable ARN. Do not wrap ARNs in synthetic GUIDs. Use `BaseNode.guid(...)` only
for graph nodes that do not have a native ARN or other stable global provider ID,
such as synthetic support nodes.

```python
@property
def as_node(self) -> AWSNode:
    properties = PolicyProperties(
        name=self.policy_name,
        displayname=self.policy_name,
        aws_account_id=self.account_id,
        aws_region="global",
        arn=self.arn,
        environmentid=account_node_id(self.account_id),
        created_at=self.create_date,
        is_aws_managed=self.is_aws_managed,
    )
    return AWSNode(kinds=[nk.POLICY], properties=properties)
```

Emit graph edges from an `edges` property typed as `Iterator[Edge]`. Use
`yield`, `yield from`, and shared helper functions such as `account_contains`
instead of building intermediate lists unless the list is needed for ordering or
deduplication.

When an edge endpoint ARN is known and that ARN is the target node ID, prefer an
ID match with `EdgePath(value=target_arn, match_by="id")` over a property match.
Reserve `ConditionalEdgePath` with `PropertyMatch` for cases where the exact
target node ID is not known, the target is not ARN-backed, or multiple stable
properties are needed to identify the node.

```python
@property
def edges(self) -> Iterator[Edge]:
    yield account_contains(self.as_node)
    yield from self._has_permissions
    yield from self._assume_roles
```

Use node and edge constants from `kinds/`. Do not inline graph kind strings in
asset code.

## DLT Resources and AWS Collection

Each DLT resource or transformer should collect one provider concept. Keep AWS
clients local to the function or deferred helper that uses them, and create them
from `SourceContext` so profile, region, and endpoint behavior remains uniform.

Use paginators for list APIs whenever AWS provides one. Attach collection
context fields such as `AccountId`, `Region`, and `Arn` before yielding records.
Preserve provider field names in yielded dictionaries; Pydantic aliases convert
them to Python attribute names later.

```python
for page in paginator.paginate():
    for instance in page.get("Instances", []):
        instance_id = instance.get("InstanceId")
        if not instance_id:
            continue

        yield {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "Arn": (
                f"arn:aws:ec2:{region_name}:{ctx.account_id}:"
                f"instance/{instance_id}"
            ),
            "Instance": instance,
        }
```

Use `dlt.defer` for per-record API expansion that performs additional network
I/O. Keep deferred helpers small and close to the transformer that owns them.

Handle optional AWS APIs at the call site. Catch `ClientError`, inspect the AWS
error code, return or yield `None` only for expected absence, and re-raise
unexpected failures.

```python
try:
    policy_response = s3.get_bucket_policy(Bucket=bucket.bucket.name)
except ClientError as error:
    code = error.response.get("Error", {}).get("Code")
    if code == "NoSuchBucketPolicy":
        return
    raise
```

Do not let source functions make graph decisions. They collect and normalize
provider records; asset classes and preprocessing transforms decide graph nodes,
edges, and lookup behavior.

## Error Handling and Scope

Use guard clauses for missing identifiers, unsupported modes, and intentionally
empty work. Keep the success path visible after validation.

```python
if max_objects_per_bucket <= 0:
    return

s3 = ctx.session.client(
    "s3",
    region_name=bucket.region,
    endpoint_url=ctx.endpoint_url,
)
```

Catch the narrowest useful exception. Do not use bare `except`. Avoid
`except Exception` outside command boundaries, and re-raise after adding context
when the error is not recoverable.

Use exceptions for exceptional failures and explicit empty values for expected
absence. Do not encode failure as loosely structured dictionaries or ambiguous
sentinel strings.

Avoid mutating caller-owned dictionaries unless the helper name and scope make
the mutation obvious. Prefer returning a new dictionary at module boundaries.

## Vertical Spacing

Use single blank lines inside functions to separate logical paragraphs: setup,
guard checks, API calls, iteration, transformation, yielding, and final return.
Do not insert blank lines between statements that are one tight operation.

```python
region_name = region.region_name
kms = ctx.session.client(
    "kms",
    region_name=region_name,
    endpoint_url=ctx.endpoint_url,
)

paginator = kms.get_paginator("list_keys")
for page in paginator.paginate():
    for key_entry in page.get("Keys", []):
        key_id = key_entry.get("KeyId")
        if not key_id:
            continue

        metadata = kms.describe_key(KeyId=key_id)["KeyMetadata"]
        yield {
            "AccountId": ctx.account_id,
            "Region": region_name,
            "Arn": metadata["Arn"],
            "KeyMetadata": metadata,
        }
```

Do not leave a blank line between a docstring and the first statement unless a
nested helper, comment, or visually distinct setup block follows.

In loops, give each filter, transformation, and yield its own paragraph when the
loop does more than a couple of trivial statements.

## Function and Class Ordering

Order modules so dependencies appear before the code that uses them when that
makes the file read naturally:

1. Module docstring, imports, constants, and type aliases.
2. Small dataclasses and Pydantic helper models.
3. Private helper functions.
4. OpenHound assets, resources, transformers, and public entry points.

Framework registration can take precedence when a file is clearer with
decorated entry points grouped together.

Inside asset classes, put Pydantic fields first, then computed or helper
properties, then `as_node`, then private edge generators, and keep the public
`edges` aggregate last when possible.

## SQL and Preprocessing

Keep DuckDB preprocessing in focused functions named for the materialized table
or lookup they create. Each helper should execute one conceptual transform.

Write multi-line SQL as triple-quoted strings. Format SQL for scanning: one
selected field per line, explicit aliases, and clear CTE names. Interpolate only
trusted identifiers such as an internal schema name; never interpolate user
values directly into SQL.

```python
def create_action_catalog_eval(
    con: duckdb.DuckDBPyConnection,
    schema: str = "aws",
) -> None:
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_catalog_eval AS
        SELECT
            alias,
            lower(alias) AS alias_lower,
            lower(service) AS service_lower
        FROM {schema}.action_catalog
        WHERE alias IS NOT NULL
          AND service IS NOT NULL
        """
    )
```

Do not duplicate policy evaluation rules in both Python and SQL unless there is
a tested reason. Keep lookup tables and graph edge generation aligned.

## Comments and Docstrings

Public modules, public classes, OpenHound assets, DLT resources, and transformers
should have concise docstrings. Private helpers need docstrings only when the
behavior is not obvious from the name and types.

Comments should explain why code is shaped a certain way, not repeat what the
next line does. Prefer a named helper over a long explanatory comment when the
logic is reused.

Remove large blocks of commented-out code before merging. Keep experimental
alternatives in issues, design notes, or separate branches. TODO comments should
include enough context that another maintainer can act on them later.

```python
# S3 returns us-east-1 buckets with no LocationConstraint.
region_name = location.get("LocationConstraint") or "us-east-1"
```

## Testing

Use pytest for behavior tests. Tests must not require real AWS credentials or
network access. Use botocore stubbers, small fakes, or minimal local fixtures.

Add focused tests when changing:

- Pydantic aliases, defaults, validators, or computed fields.
- Source resources and transformers, including expected empty or missing API
  responses.
- Graph node IDs, node properties, and emitted edge paths.
- DuckDB preprocessing SQL and lookup behavior.
- Error handling for optional AWS APIs.

Keep fixtures small and purpose-built. Avoid large captured AWS responses unless
the exact provider shape is the behavior under test.

## Practical Defaults

Keep code direct and local. Prefer a small function over a class unless there is
state, lifecycle, or a clear OpenHound/Pydantic framework reason for the class.

Use `pathlib.Path` for filesystem paths. Use context managers for resources that
need cleanup. Do not create global AWS clients, sessions, database connections,
or mutable caches at import time.

Build output dictionaries explicitly at DLT boundaries. The explicit shape is
easier to review than clever merging when records become graph inputs.

Use `functools.lru_cache` only for pure deterministic lookups. Do not cache
values that depend on AWS credentials, selected region, local files that may
change during a run, or request-specific context.

Do not log secrets, credentials, raw policy documents that may contain sensitive
conditions, or full provider records by default. Log identifiers and counts that
help diagnose collection without exposing customer data.

Prefer readable control flow over abstractions that only hide one or two calls.
Add an abstraction when it removes repeated provider envelope handling, protects
a graph invariant, or centralizes a policy that is easy to get wrong.
