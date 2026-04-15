# InlinePolicy

## OpenGraph node/edge properties
This section describes the exported OpenGraph asset(s) for the InlinePolicy class. Each resource wrapped with the @app.asset decorator will export an OpenGraph node, multiple edges or a combination of both for automated documentation.

### Node Properties
::: openhound_aws.models.inline_policy
    options:
      members:
          - InlinePolicyNode
          - ExtendedProperties




### Edges

| Start | End | Kind | Description |
|-------|-----|------|-------------|
| `AWSUser` | `AWSInlinePolicy` | `AWSAttachesPolicy` | IAM user uses inline policy |
| `AWSGroup` | `AWSInlinePolicy` | `AWSAttachesPolicy` | IAM group uses inline policy |
| `AWSRole` | `AWSInlinePolicy` | `AWSAttachesPolicy` | IAM role uses inline policy |



## Raw resource properties
This section describes the raw resource fields as present in the exported jsonl/parquet files.

::: openhound_aws.models.inline_policy.InlinePolicy
