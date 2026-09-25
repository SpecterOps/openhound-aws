# AWS runtime credentials

For AWS Organizations collection, omit `profile_name` to use the AWS SDK's
default credential provider chain. The collector creates the SDK session with
`profile_name=None`; it does not require AWS configuration or shared credential
files in the container.

On EKS, this allows the SDK to use credentials supplied by EKS Pod Identity
through the container credential endpoint. On EC2, the same configuration can
use the instance profile through the Instance Metadata Service (IMDS). The SDK
can also use its normal environment-variable and ECS credential providers.

```toml
[sources.source.aws.credentials]
region_name = "us-east-1"
org_role_name = "OpenHoundCollectorRole"
org_role_session_name = "openhound-aws-org-collection"
include_management_account = true
```

Set `profile_name` only when the organization collector must use a named AWS
SDK profile. Single-account collection and multi-profile collection still
require `profile_name` and `profile_names`, respectively.
