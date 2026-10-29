# AWS authentication

Collection is driven by an AWS config file. The collector collects every
profile marked `bloodhound_collect = true`, and boto3 resolves each profile's
assume-role chain exactly as the file writes it. The `collect` command gets
that file in one of two ways:

- **Operator config**: set `aws_config_file`. The file is used as-is and no
  organization survey runs.
- **Organization survey**: leave `aws_config_file` unset and set
  `management_account_id`. `collect` inventories the organization, writes the
  AWS config, and then collects from it.

```mermaid
flowchart TD
  START["collect"] --> Q1{"aws_config_file set?"}
  Q1 -- yes --> CFG[("AWS config")]
  Q1 -- no --> Q2{"management_account_id set?"}
  Q2 -- no --> ERR["Startup error"]
  Q2 -- yes --> SURVEY["Survey: source identity assumes management_role_name,<br/>lists ACTIVE accounts, writes the AWS config"]
  SURVEY --> CFG
  CFG --> COLLECT["Collect every bloodhound_collect profile;<br/>Organizations data from the management profile"]
```

## Organization survey

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
management_role_name = "ManagementCollectorRole"
collector_assumed_role_name = "OpenHoundCollectorRole"
collector_assumed_role_session_name = "openhound-aws-collection"
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `management_account_id` | required | Management account to survey. |
| `management_role_name` | `collector_assumed_role_name` | Role the source identity assumes in the management account. It is used for the survey, Organizations data, and management-account collection. |
| `collector_assumed_role_name` | required | Role assumed in every member account. |
| `collector_assumed_role_session_name` | `openhound-aws-collection` | `role_session_name` on every generated profile. |
| `collector_profile_name` | runtime identity | AWS SDK profile used as the source identity. |
| `runtime_auth_mode` | `auto` | `auto`, `web_identity`, or `default_chain` when no profile is named. See [AWS runtime credentials](runtime-credentials.md). |
| `survey_only` | `false` | Write the AWS config and stop, so it can be reviewed before collection. |

The survey writes `$XDG_CONFIG_HOME/openhound/aws/config`, or
`~/.config/openhound/aws/config`, and backs up the previous file. It makes only
STS and Organizations calls. If the management role cannot be assumed or the
accounts cannot be listed, `collect` stops before writing anything.

### How the chain is written

The root of every chain is the source identity:

| Source identity | Root directive |
| --- | --- |
| `collector_profile_name = "X"` | `source_profile = X`. Profile X and its `source_profile` and SSO session dependencies are copied in; static keys never are. |
| EKS Pod Identity or ECS task role | `credential_source = EcsContainer` |
| EC2 instance profile | `credential_source = Ec2InstanceMetadata` |
| Environment variables | `credential_source = Environment` |
| IRSA web identity | `source_profile = openhound-runtime-web-identity`, a generated profile with `role_arn` and `web_identity_token_file` |

The management profile, `openhound-management`, assumes `management_role_name`
from the root. Each member profile, `openhound-account-<id>`, assumes
`collector_assumed_role_name` with `source_profile = openhound-management`.
Accounts created by AWS Organizations trust the management account by default,
so member roles need no extra trust for this chain.

When the source identity already is `management_role_name` in the management
account, no extra hop is written: the source profile becomes the management
profile, and members chain from it. Environment-variable credentials cannot
fill that role, because boto3 ignores them for a named profile; use
`collector_profile_name` or credentials that assume the management role.

```ini
[profile openhound-management]
role_arn = arn:aws:iam::111111111111:role/ManagementCollectorRole
role_session_name = openhound-aws-collection
credential_source = EcsContainer
bloodhound_collect = true
bloodhound_organization_management = true

[profile openhound-account-222222222222]
role_arn = arn:aws:iam::222222222222:role/OpenHoundCollectorRole
role_session_name = openhound-aws-collection
source_profile = openhound-management
bloodhound_collect = true
```

The management account is always collected. Regional resources are collected
in every enabled region. STS calls and region discovery use
`AWS_DEFAULT_REGION`, else the profile's `region`, else `AWS_REGION`, else
`us-east-1`.

## Operator config

Set `aws_config_file` to collect from a config you maintain, for example a
survey output you edited, a single account, or several independent accounts.

```toml
[sources.source.aws.credentials]
aws_config_file = "/app/.aws/openhound-config"
```

| Key in the AWS config | Meaning |
| --- | --- |
| `bloodhound_collect = true` | Collect this profile's account. Profiles without it are only used as `source_profile` links. |
| `bloodhound_organization_management = true` | This profile also supplies AWS Organizations data. Set it on at most one profile. |

Any boto3 profile works, including SSO, `credential_process`, static
credentials in `credentials_file`, and role chains. A profile that cannot
authenticate is logged as an error and skipped, and collection continues with
the others; when it is the management profile, no AWS Organizations data is
collected. Collection fails only when no profile authenticates. A survey that
cannot authenticate the management role stops `collect` before collection.
Two profiles that resolve to the same account are collected once.

To make member hops assume directly from the source identity instead of
through the management role, edit the survey output so each member profile
uses the root directive, and pass it as `aws_config_file`. Each member role
must then trust the source identity.

## Removed settings

These settings were removed in 0.4.0. `collect` fails at startup when one is
set and names its replacement.

| Removed | Replacement |
| --- | --- |
| `profile_name` | `collector_profile_name`, or a profile in `aws_config_file` |
| `profile_names` | `aws_config_file` with one `bloodhound_collect` profile per account |
| `org_role_name` / `org_role_session_name` | `collector_assumed_role_name` / `collector_assumed_role_session_name` |
| `region_name` | None; every enabled region is collected |
| `include_management_account` | None; the management account is always collected |
| `source_account` | None; the source identity is `collector_profile_name` or the runtime identity |
| `auto_generate_config`, `generated_config_dir`, `config_file` | `aws_config_file` |
| `stop_after_config_generation` | `survey_only` |
