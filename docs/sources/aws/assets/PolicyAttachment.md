# PolicyAttachment

## OpenGraph node/edge properties
This section describes the exported OpenGraph asset(s) for the PolicyAttachment class. Each resource wrapped with the @app.asset decorator will export an OpenGraph node, multiple edges or a combination of both for automated documentation.



### Edges

| Start | End | Kind | Description |
|-------|-----|------|-------------|
| `AWSUser` | `AWSPolicy` | `AWSAttachesPolicy` | User attaches policy |
| `AWSGroup` | `AWSPolicy` | `AWSAttachesPolicy` | Group attaches policy |
| `AWSRole` | `AWSPolicy` | `AWSAttachesPolicy` | Role attaches policy |



## Raw resource properties
This section describes the raw resource fields as present in the exported jsonl/parquet files.

::: openfetch_aws.models.policy_attachments.PolicyAttachment
