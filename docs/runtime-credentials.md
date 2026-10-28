# AWS runtime credentials

When `collector_profile_name` is omitted, the organization survey uses the AWS
identity available to the runtime as the source of every assume-role chain. No
AWS config or shared credentials file is needed in the container.

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
management_role_name = "ManagementCollectorRole"
collector_assumed_role_name = "OpenHoundCollectorRole"
```

The survey resolves the runtime identity with the AWS SDK default credential
chain and writes the matching directive on the management profile:

| Runtime | Directive |
| --- | --- |
| EKS Pod Identity, ECS task role | `credential_source = EcsContainer` |
| EC2 instance profile (IMDS) | `credential_source = Ec2InstanceMetadata` |
| Environment variables | `credential_source = Environment` |
| IRSA (`AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`) | a generated `openhound-runtime-web-identity` profile |

`runtime_auth_mode` selects between IRSA and the default chain:

- `auto` (default) uses IRSA when both IRSA variables are set and the token
  file exists, and the default chain otherwise.
- `web_identity` requires IRSA and fails if it is incomplete.
- `default_chain` ignores IRSA variables.

The generated config depends on the runtime's credential endpoint or token
file, so it is valid only where the survey ran. `collect` surveys and collects
in one run, so this always holds. To reuse a survey elsewhere, edit its root
directive before passing it as `aws_config_file`.
