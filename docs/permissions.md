# AWS permission evaluation contributor guide

Permission evaluation is initiated while converting an AWS Account. DuckDB
provides pre-resolved, bounded policy requests; the generic Rust evaluator
decides which requests are allowed; Python projects allowed permissions into
graph edges.

Use this guide when adding an AWS resource, modeling another action for an
existing resource, or deciding whether permission behavior needs custom code.
The normal path should not require changes to SQL, Rust, or the dispatcher.

## Separation of duties

| Layer | Responsibility | Typical files |
|---|---|---|
| Collection | Fetch the resource, its policy, and the fields needed by graph conversion | `models/`, `resources/`, `source.py` |
| Preprocessing | Normalize policies, resolve candidate targets, and build bounded native requests | `transforms.py`, `sql/` |
| Authorization | Apply identity policies, boundaries, SCPs, RCPs, and resource policies | `native/src/lib.rs` |
| Projection | Turn an already-authorized fact into graph edges and service compositions | `targets.py`, `dispatcher.py`, service projectors |

Do not put graph kinds or service names in the native evaluator. Do not
reevaluate IAM policy semantics in a projector. A custom projector may reject
an authorized fact because of collected resource state, or combine it with
another authorized fact, but it receives authorization as complete.

## Choose the smallest extension path

1. **Ordinary target:** an allowed action becomes one principal-to-resource
   edge. Add a permission definition and a standard target.
2. **Resource-policy-aware target:** the action also accepts authorization or
   restrictions from an IAM-style resource policy. Use the ordinary path and
   declare the resource-policy mode. Collect the policy into the shared
   `resource_policies` table.
3. **Custom projection or composition:** the graph result depends on resource
   state, changes endpoints, or requires another authorized action. Keep Rust
   authorization generic and add one explicit Python projector or composition.
4. **New authorization semantics:** change Rust only for a generic IAM feature
   that applies across services, such as another condition operator. A
   service-specific source that is not an IAM policy, such as an ACL or grant,
   should enter through an explicit typed source instead of adding service
   branches to Rust.

If the first or second path can express the resource, stop there.

## File map

| Start here | Purpose |
|---|---|
| `permissions/definitions/<service>.py` | Declare modeled actions and their authorization/projection route |
| `permissions/catalog.py` | Combine every service definition tuple into the validated catalog |
| `permissions/targets.py` | Register graph resource types that receive standard finalized edges |
| `permissions/native_evaluation.py` | Stream bounded requests to Rust, rebuild sparse evidence, and separate projection rows |
| `permissions/dispatcher.py` | Register and invoke custom projection handlers during Account conversion |
| `permissions/<service>_permissions.py` | Apply service state to already-authorized facts; not an IAM evaluator |
| `native/src/lib.rs` | Generic IAM statement, condition, scope, and evidence evaluation |

When debugging a missing edge, follow that order: definition, target inventory,
native result, then projection. Avoid starting in a service projector unless
the native result is already present.

## Preprocessing stages

`transforms.py` exposes four ordered stages. The numeric SQL filenames still
show their order within a stage; they are no longer the only description of the
pipeline.

All preprocessing queries live in `sql/`, including parameterized catalog and
bounded identity-route statements. `transforms.py` only loads those files,
supplies Python-owned catalog rows, and orchestrates target shards. Keep new
SQL in a named static file instead of embedding query text in Python.

| Stage | SQL range | Durable conversion contract |
|---|---|---|
| Policy normalization | 00-47 | Normalized policy statements and principal/resource condition contexts |
| Permission requests | 49-62 | Native evaluation batches and bounded S3 source candidates |
| Service conversion inputs | 98-106 | Structural relationships, resource contexts, and bounded S3 partitions |
| Lookup finalization | 110 | Indexes for selective conversion-time lookups |

The native conversion handoff separates compact account headers, resource
program batches, and account-clustered scalar requests. Python forms one
512-resource batch while streaming those rows to the generic Rust evaluator;
DuckDB does not materialize nested request lists. SQL expands S3 bucket-policy
and ACL sources only far enough to build bounded conversion partitions; the S3
converter applies resource policies and generic policy ceilings. SQL no longer
duplicates authorization decisions.

Phase 56 contains only native independent authorization sources: non-S3
resource-policy Allows and KMS grants. S3 policy and ACL candidates bypass that
native staging relation and remain in their bounded phase-55 tables until S3
conversion input is assembled in phase 105.

The cross-language numeric contract is named in `10_policy_macros.sql`:
`native_no_program_id()` is the unsigned 32-bit sentinel for an absent optional
SCP, RCP, or authorization-source program, and
`native_resource_partition_size()` defines the resource-program batch size.
Account IDs remain strings and never use the program sentinel.

## Action routes

Every modeled action has one `PermissionDefinition` in
`permissions/definitions/`. Its route fields answer separate questions:

- `projection` selects the graph consumer for an allowed action;
- `accepts_resource_policy` declares whether resource-policy authorization is
  an independent source for that action; and
- `resource_policy_mode` declares how an identity-derived request combines with
  the resource policy.

The modes are generic: `NONE`, `DENY_ONLY`, `CROSS_ACCOUNT_ALLOW`, and
`REQUIRE_ALLOW`. They become request booleans before native evaluation. The
Rust library does not inspect resource types or service names.

Most actions use `PermissionProjection.STANDARD` and require no custom code.
Roles, KMS, Lambda, EC2, SSM, and S3 use named service projections because
their graph output needs trust, resource-policy, resource-state, or composed
service context. `PRINCIPAL` handles self-targeted and principal-composition
edges.

Each projection has one handler registered in `dispatcher.py`:

```python
@projection_handler(PermissionProjection.EC2, row_field="ec2")
def account_ec2_permission_edges(
    context: AccountProjectionContext,
    rows: Iterable[tuple],
) -> Iterator[Edge]:
    ...
```

In simple terms, a projection handler is the last step between an allowed IAM
result and the graph. Rust has already answered **whether the action is
allowed**. The permission definition says **which relationship that action
represents**. The projection handler says **how to turn that allowed result
into the final edge or edges**. It must not evaluate the policy again.

The `STANDARD` handler performs the normal operation: emit the edge declared by
the permission definition from the principal to the resource. A named handler
is needed only when that direct operation is insufficient—for example, when
the final graph output depends on collected resource state, uses different
endpoints, or combines multiple allowed permissions. Therefore, adding a new
resource normally means selecting `STANDARD`, not writing another handler.

`projection_handler` records the function and the corresponding
`AccountPermissionRows` field in `PROJECTION_ROUTES`. It returns the function
unchanged. During Account conversion, `account_permission_edges()` iterates the
projection enum, reads the registered row field, and calls the handler with the
shared account context and those rows. Registration rejects duplicate
projections and unknown row fields; module import rejects projections without a
registered handler.

This is the complete runtime association:

```text
Rust: action is allowed
  -> PermissionDefinition: action represents this graph relationship
  -> PermissionDefinition.projection: select its output path
  -> AccountPermissionRows field: supply that path's allowed rows
  -> @projection_handler function: create the final edge(s)
  -> optional service projector: apply resource state or composition
```

`AccountProjectionContext` contains the account ID, lookup manager, and shared
state needed by multiple handlers. KMS runs before SSM and stores its compiled
key context there so SSM does not rebuild it. EKS is explicitly invoked as a
secondary composition consumer; it is not a primary projection route.

Preprocessing materializes the same definitions in DuckDB's `action_routes`
table. Do not add a separate SQL action list: update the Python definition and
test its projection instead.

### Permission definition fields

Every action is represented by one immutable `PermissionDefinition`:

| Field | Meaning |
|---|---|
| `action` | Canonical AWS action, such as `example:ReadWidget` |
| `edge_kind` | Graph edge emitted for the action, or `None` when the action is only a composition prerequisite |
| `resource_types` | Resource types on which the action can operate |
| `projection` | Consumer of an allowed result; use `STANDARD` unless graph behavior requires a named path |
| `accepts_resource_policy` | Whether a resource-policy Allow can independently authorize the action |
| `resource_policy_mode` | How identity-derived requests are constrained or authorized by resource policy |
| `target` | Exceptional account, parent, or self target routing; omit for a direct resource target |

`ResourcePolicyMode` is deliberately service-independent:

| Mode | Use when |
|---|---|
| `NONE` | The action does not consult an IAM-style resource policy |
| `DENY_ONLY` | Applicable resource-policy Denies restrict the request, but an Allow is not required |
| `CROSS_ACCOUNT_ALLOW` | A resource-policy Allow is required for cross-account access |
| `REQUIRE_ALLOW` | The resource policy must allow the request, such as a role trust or KMS key policy |

These modes compile into request booleans before Rust evaluation. They must not
be reproduced with resource-type checks in Rust.

## Add an ordinary resource with permissions

### 1. Collect and model the resource

1. Add or update the Pydantic asset in `models/<resource>.py`.
2. Add a statically registered resource or transformer in
   `resources/<service>.py` and export it from `resources/__init__.py`.
3. Include the resource group from `source.py`.
4. Pipe the collected resource through `resource_identity(...)` so its ARN,
   account, region, service, and resource type enter
   `resources_with_identities`.

The permission pipeline cannot target a resource that is absent from that
inventory.

### 2. Register graph kinds

1. Define the node and edge kind constants under `kinds/`.
2. Add the resource type to `SERVICE_TO_NODE_KIND` in `kinds/mapping.py`.
3. Declare only structural edges on the resource asset. Standard permission
   edges are emitted by the Account asset and should not be repeated on the
   resource model.

### 3. Define the actions

1. Add `permissions/definitions/<service>.py`, or extend the existing file.
2. Add one `PermissionDefinition` per modeled action.
3. Export the definition tuple through `permissions/catalog.py`.
4. Add the graph-facing resource type to `PERMISSION_TARGETS` in `targets.py`.

For example, an ordinary definition has no custom projection or policy mode:

```python
PermissionDefinition(
    "example:ReadWidget",
    ek.CAN_READ_WIDGET,
    frozenset({"example:widget"}),
)
```

Import-time catalog validation catches duplicate actions, missing standard
targets, and missing node-kind mappings.

### 4. Add exceptional target routing only when needed

By default, a permission targets a collected resource ARN. Use
`ActionTargetDefinition` only when AWS defines a different target:

- `mode="account"` for actions that create or configure account-level state;
- `mode="parent"` when an action is evaluated against one resource but emits
  an edge to its parent; or
- `mode="self"` for principal self-management actions.

The target definition can also declare regional scope, an ARN suffix, or that
the original evaluation target must be preserved. Follow an existing action
with the same AWS targeting semantics and add a focused route test. Do not add
a one-off SQL action branch.

### 5. Validate the ordinary path

At minimum, test that:

- the action appears once in `PERMISSION_DEFINITIONS`;
- the expected action/resource type and projection are materialized in the
  DuckDB catalogs;
- an allowed finalized row produces the expected edge kind and endpoints; and
- Denied rows and unrelated resource types produce no edge.

## Standard projection ownership

The central registry supplies dispatch and Account edge declarations. Do not
add a model-specific finalized-permission method or permission `EdgeDef`
entries to the resource model; the Account asset emits these edges.

The CloudFormation definitions are a compact ordinary example. Lambda contains
both ordinary management actions and one resource-policy-aware custom
projection. EC2 and SSM demonstrate projectors that apply collected state or a
composition after authorization.

## Existing special paths

Some resources require additional projection after the complete native policy
decision:

- IAM roles project authorized role-trust results.
- KMS keys apply key state and grant-specific behavior.
- Lambda projects native invocation decisions.
- EC2 edges depend on instance state and composed capabilities.
- SSM parameter access can require KMS permissions.
- S3 combines bucket policies, ACLs, public-access settings, and object scope.

Role projection uses the generic finalized-row projector. KMS, Lambda, EC2,
and SSM have small service projectors that consume `EvaluatedPermission` facts
directly and do not inherit authorization behavior. SSM retains a lookup only
to build the runtime context for its KMS composition. The only Python
resource-policy evaluator is `s3_policy_evaluation.py`, which exists
specifically for S3's remaining policy, ACL, public-access, and object-routing
path.

These paths are currently explicit functions in `dispatcher.py`. Do not route a
new resource through one merely because it belongs to the same AWS service. Add
a custom path only when standard finalized projection cannot represent the AWS
semantics or graph edge.

To add a genuinely new custom projection:

1. Add its stable value to `PermissionProjection`.
2. Add the matching field to `AccountPermissionRows` and populate it in
   `_account_rows()`.
3. Add one `@projection_handler(..., row_field=...)` function with the standard
   `(AccountProjectionContext, rows)` signature.
4. Keep resource-specific state or edge composition in a small service
   projector; do not add service branches to Rust.
5. Add route-registration and focused projector tests.

Most new resources should use `STANDARD` and skip all five custom-projection
steps.

## Resource-policy-aware targets

Resource-policy statements use the same native evaluator as identity policies,
boundaries, SCPs, and RCPs. A resource-policy-aware action declares
`accepts_resource_policy` and its `resource_policy_mode`; it does not add Rust
service logic. S3 ACLs, KMS grants, and resource-state projection remain named
specialized inputs because they are not IAM policy statements.

To add one:

1. Complete the ordinary resource workflow.
2. Collect each policy through an explicit transformer with
   `table_name="resource_policies"` and `columns=ResourcePolicyAsset`.
3. Set `accepts_resource_policy=True` when a matching resource-policy Allow can
   independently authorize the action.
4. Select the `resource_policy_mode` that describes how identity-derived
   requests interact with the policy.
5. Add same-account, cross-account, Principal/NotPrincipal, explicit Deny, and
   conditional evidence tests appropriate to the selected mode.

The Lambda resource-policy transformer and `lambda:InvokeFunction` definition
show this path. KMS and role trust use `REQUIRE_ALLOW`; their service projectors
exist for graph behavior, not to reevaluate the policy.

## Add a custom projector or composition

Use a named projection only when a standard principal-to-resource edge cannot
represent the output. Before adding one, write down the state or second
permission that changes the graph result.

1. Add a descriptive `PermissionProjection` value.
2. Assign only the relevant actions to it.
3. Decide whether its rows need the resource account's conversion context and
   update `PermissionProjection.dispatch_to_resource_account` accordingly.
4. Route its finalized rows in `_account_rows()` in `native_evaluation.py`.
5. Add one explicit dispatcher handler.
6. Put resource-state logic in a small `PermissionProjector` subclass, or put
   multi-permission logic in a named composition module.
7. Declare and preprocess only the resource context that projection consumes.

Projectors consume `EvaluatedPermission`; they should not accept normalized
policy statements, call the native evaluator, or construct a
`ProvisionalPermission`. Evidence returned by Rust must be carried onto the
edge rather than rebuilt through a second authorization pass.

## When to change the Rust evaluator

Adding a resource or action is not a reason to edit Rust. Change
`native/src/lib.rs` only when the shared IAM evaluator lacks service-independent
semantics, for example:

- an IAM condition operator or set modifier;
- generic Action, Resource, Principal, or Not* matching behavior;
- policy-variable resolution; or
- evidence needed to represent an unresolved generic IAM decision.

When extending Rust:

1. Keep request routing in Python/DuckDB and pass generic flags or context.
2. Do not inspect AWS service names, resource types, graph kinds, or edge kinds.
3. Preserve the three native outcomes: Denied, Allowed, and Conditional.
4. Return sparse evidence references for unresolved selectors or conditions;
   Python rehydrates those references into graph evidence without reevaluation.
5. Add native tests using an arbitrary resource such as `example:widget`, plus
   Python contract tests for evidence reconstruction.

For a non-policy authorization source, first determine whether preprocessing
can represent it as an independent source attached to a normal native request.
Only S3 currently retains a Python policy evaluator because its combined ACL,
public-access, bucket/object, and bounded-routing behavior is intentionally
isolated. Do not use S3 as the template for an ordinary new resource.

## Validation and rerun rules

Use an isolated environment outside the repository:

```bash
PYTHONPATH=. \
UV_PROJECT_ENVIRONMENT=/tmp/openhound-aws-contributor-venv \
uv run --frozen pytest -q

cargo fmt --check
cargo test
```

- Rerun preprocessing and conversion after changing definitions, target
  routing, collected policy/resource inventory, SQL, or the Rust evaluator.
- Conversion-only is sufficient for a projector-only change when the durable
  lookup contract is unchanged.
- Compare graph nodes, edge endpoints/kinds, and condition evidence against a
  previous run. Counts alone do not validate evidence preservation.
- Record preprocessing time/peak memory and account conversion throughput for
  changes to SQL, batching, or the native boundary.

## Pull-request checklist

- The resource is collected, modeled, exported, and included in the source.
- Permission-bearing resources enter `resources_with_identities`.
- Node and edge kinds plus `SERVICE_TO_NODE_KIND` are registered.
- Every action has one `PermissionDefinition` and the simplest valid
  projection.
- Standard graph targets are present in `PERMISSION_TARGETS`.
- IAM-style resource policies use the shared `resource_policies` input.
- Custom projectors contain graph/resource-state behavior only.
- Rust changes are generic and return sparse evidence when evaluation is not
  definite.
- Focused tests, the full suite, formatting, and representative graph checks
  pass.
