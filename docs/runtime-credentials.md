# AWS runtime credentials

When `collector_profile_name` is omitted, the organization survey uses the
identity available to the runtime. Runtime credential endpoints and token
files must remain available throughout collection.

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
management_role_name = "ManagementCollectorRole"
collector_assumed_role_name = "OpenHoundCollectorRole"
member_role_source = "source"
runtime_auth_mode = "default_chain"
```

The survey logs the resolved boto3 credentials method, caller identity, and
root directive. It writes that directive on an assumed management profile and,
with `member_role_source = "source"`, directly on every member profile. With
`management`, members chain through the management profile. When management
needs no hop, both choices use the same starting identity. See the full
[authentication decision tree](authentication.md).

| Runtime | Boto3 method | Root directive |
| --- | --- | --- |
| Pod Identity, ECS task role | `container-role` | `credential_source = EcsContainer` |
| EC2 instance profile | `iam-role` | `credential_source = Ec2InstanceMetadata` |
| Environment credentials | `env` | `credential_source = Environment` |
| IRSA | `assume-role-with-web-identity` | `source_profile = openhound-runtime-web-identity`; generated web-identity profile |
| SDK profile provider | Provider's method, such as `sso` or `custom-process` | Named `source_profile` reference |

`runtime_auth_mode` selects local providers; it performs no cross-account
probe and infers no role permissions:

- `auto` (default) selects IRSA when `AWS_ROLE_ARN` and
  `AWS_WEB_IDENTITY_TOKEN_FILE` are set and the token file exists; otherwise it
  uses the default chain.
- `web_identity` requires those variables and an existing token file. Missing
  IRSA configuration is an error.
- `default_chain` uses the SDK's normal credential chain, which includes IRSA.

When static environment credentials and IRSA variables coexist, `auto`
promotes IRSA above the environment credentials by bootstrapping a temporary
profile. This reverses the SDK's normal precedence, in which environment
credentials win. Set `web_identity` explicitly to require IRSA or
`default_chain` explicitly to retain the SDK order. A named
`collector_profile_name` always selects that profile instead.

The generated config is valid only where its runtime providers are available.
The survey and collection run in the same process environment. Bare environment
credentials already in the management account cannot be used without a
management hop: use the `credentials_file` plus `collector_profile_name` CI
pattern in the authentication guide.
