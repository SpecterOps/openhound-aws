# EKSPodIdentity

## OpenGraph node/edge properties
This section describes the exported OpenGraph asset(s) for the EKSPodIdentity class. Each resource wrapped with the @app.asset decorator will export an OpenGraph node, multiple edges or a combination of both for automated documentation.



### Edges

| Start | End | Kind | Description |
|-------|-----|------|-------------|
| `KubePod` | `AWSUser` | `KubeRunsAs` | Pod runs as AWS user edge |
| `KubeServiceAccount` | `AWSRole` | `AWSAllowsAssume` | Kube SA allowed to assume AWS IAM role |



## Raw resource properties
This section describes the raw resource fields as present in the exported jsonl/parquet files.

::: openhound_aws.models.pod_identity.EKSPodIdentity
