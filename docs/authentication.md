# AWS authentication

Collection reads only an AWS config file. Every profile with
`bloodhound_collect = true` is collected. At most one collected profile may set
`bloodhound_organization_management = true`; it also supplies Organizations data.
Boto3 honors the profile settings, including SSO, `credential_process`, region,
role duration and role chains. The same configuration covers the SAML data of
every collected account (see [SAML data](saml.md)).

Choose one configuration strategy:

- **Finished operator config:** set `aws_config_file`. No survey runs. Use this
  for single accounts, independent accounts, mixed member-role trust within an
  organization, or different target role names per account.
- **Organization survey:** leave `aws_config_file` unset. Set
  `management_account_id`, `collector_assumed_role_name`, and the required
  `member_role_source` (`source` or `management`). The survey discovers active
  accounts and writes the file collection reads.

```toml
[sources.source.aws.credentials]
aws_config_file = "/app/.aws/collection-config"
# Optional when profiles use static keys:
credentials_file = "/app/.aws/credentials"
```

`aws_config_file` conflicts with **every explicitly configured survey setting**:
`management_account_id`, `management_role_name`, `collector_assumed_role_name`,
`collector_assumed_role_session_name`, `collector_profile_name`,
`source_config_file`, `member_role_source`, `survey_only`, and `runtime_auth_mode`.
Startup errors name all conflicting keys, including explicitly set defaults such
as `survey_only = false` or `runtime_auth_mode = "auto"`. `credentials_file` and
`endpoint_url` may be used with either strategy.

## Step 1: Choose the starting identity

The survey supports three forms of starting authentication:

1. **Profile in the default AWS config:** set `collector_profile_name`. The
   survey reads `~/.aws/config`, or `AWS_CONFIG_FILE` when set.
2. **Profile in a mounted config:** set `collector_profile_name` and
   `source_config_file`. Also set `credentials_file` if the profile uses static
   keys. This supports containers and managed collectors whose other settings
   arrive through secrets.
3. **Runtime identity:** omit `collector_profile_name`. The survey resolves the
   local credential provider according to `runtime_auth_mode`. See
   [AWS runtime credentials](runtime-credentials.md) for IRSA precedence.

| Starting identity | Generated root directive |
| --- | --- |
| Named profile `X` | `source_profile = X` |
| Pod Identity or ECS task role | `credential_source = EcsContainer` |
| EC2 instance profile | `credential_source = Ec2InstanceMetadata` |
| Environment credentials | `credential_source = Environment` |
| IRSA | `source_profile = openhound-runtime-web-identity`; generated profile with `role_arn` and `web_identity_token_file` |

The survey copies the starting profile, its `source_profile` dependencies, and
referenced `sso-session` sections into the generated file. Static keys are never
copied; they stay in the shared credentials file. Upstream hub roles, SSO and
credential processes belong in the operator's file and are resolved by boto3.
The source config is read-only input, and the survey refuses to overwrite user
AWS files. Each survey logs the caller identity, boto3 credentials method, and
root directive without logging keys or tokens.

For a managed collector, mount the input files read-only, and configure the
following credentials section through the collector's secrets configuration:

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
collector_profile_name = "starting"
source_config_file = "/mounted/aws/config"
credentials_file = "/mounted/aws/credentials"
collector_assumed_role_name = "OpenHoundCollectorRole"
member_role_source = "source"
```

The equivalent environment settings include
`SOURCES__AWS__CREDENTIALS__SOURCE_CONFIG_FILE` and
`SOURCES__AWS__CREDENTIALS__COLLECTOR_PROFILE_NAME`. Do not set `aws_config_file`
for survey input: that selects finished-config collection instead.

## Step 2: Reach the management account

`management_role_name` defaults to `collector_assumed_role_name`. The survey
calls STS GetCallerIdentity on the starting identity:

- If the caller is in `management_account_id` and `management_role_name` was
  omitted, the caller lists the organization and collects the management
  account itself. This applies to any identity in that account.
- If `management_role_name` is explicit, the caller uses itself only when it
  already is that role in the management account. Otherwise it assumes the
  requested role, including when starting in the same account.
- A caller outside the management account assumes the management role.

An assumed management role must trust the starting identity. The generated
`openhound-management` profile writes only this one management hop. Longer
paths must be part of a named starting profile's own chain. When no hop is
needed, the starting profile becomes the management profile; bare container or
instance-metadata identities use an empty management profile resolved by boto3.
The management account is always collected through its management profile.

### CI with environment credentials in the management account

Bare environment credentials cannot be the no-hop management identity: boto3
ignores environment credentials once a profile is explicitly selected. This is
a startup error. In CI, write the job's temporary credentials to a shared
credentials file, keep it private, and select its profile:

```ini
# /run/aws/credentials: populated by CI, including the session token
[ci]
aws_access_key_id = <job-access-key>
aws_secret_access_key = <job-secret-key>
aws_session_token = <job-session-token>
```

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
collector_profile_name = "ci"
credentials_file = "/run/aws/credentials"
collector_assumed_role_name = "OpenHoundCollectorRole"
member_role_source = "source"
```

Keep the file available throughout collection. The generated config refers to
`ci` and contains no key material. A separate source config is optional for a
profile whose static credentials are entirely in `credentials_file`.

## Step 3: Choose each member's role path

`collector_assumed_role_name` is required and names one target role throughout
the organization. `member_role_source` is also required, including when no
management hop is needed. It has exactly two values:

- `source`: member profiles assume the target role directly from the starting
  identity, using the root directive from step 1. This preserves both 0.3.x
  management-account and dedicated-source-account layouts.
- `management`: member profiles assume the target role from the management
  profile (`source_profile = openhound-management` when a management hop exists).

When step 2 assumed nothing, both choices write the same file. The survey never
probes member roles to choose a path. Configure the intended path explicitly.

| Management path | Member choice | Management-role trust | Member-role trust |
| --- | --- | --- | --- |
| No hop | Either | No extra assumption | Management starting identity/account |
| Assumed | `source` | Starting identity | Starting identity |
| Assumed | `management` | Starting identity | Management identity/account |

For example, a dedicated source account whose member roles trust only that
source account uses:

```toml
[sources.source.aws.credentials]
management_account_id = "111111111111"
management_role_name = "ManagementCollectorRole"
collector_profile_name = "source-account"
collector_assumed_role_name = "OpenHoundCollectorRole"
member_role_source = "source"
```

Use `management` when member-role trust names the management identity instead.
The survey does not support mixed trust paths or per-account role names; use a
finished operator config for those organizations.

## Step 4: Survey and collect

The survey makes only STS and Organizations calls. It writes
`$XDG_CONFIG_HOME/openhound/aws/config`, or `~/.config/openhound/aws/config`, and
backs up the previous output. Management authentication or account-listing
failure stops collection. `survey_only = true` writes the file and stops.

Collection authenticates every marked profile up front. Failed profiles are
logged and skipped; collection fails only when none authenticate. Failure of
the management profile omits Organizations data. Duplicate accounts are
collected once. After the collection pipeline finishes, one summary line names
the accounts collected and profiles/accounts skipped, with authentication or
duplicate reasons. It marks interrupted pipelines; the account inventory does
not guarantee every resource read succeeded.

Regional resources are collected in every enabled region. STS and region
discovery use `AWS_DEFAULT_REGION`, else the profile's `region`, else
`AWS_REGION`, else `us-east-1`.

| Survey setting | Default |
| --- | --- |
| `management_account_id` | Required |
| `collector_assumed_role_name` | Required |
| `member_role_source` | Required: `source` or `management` |
| `management_role_name` | Derived from `collector_assumed_role_name`; explicit setting requests that role |
| `collector_profile_name` | Runtime identity |
| `source_config_file` | Default AWS config path |
| `collector_assumed_role_session_name` | `openhound-aws-collection` |
| `runtime_auth_mode` | `auto` |
| `survey_only` | `false` |

## Removed settings

These settings were removed in 0.4.0. Startup errors name their replacements.

| Removed | Replacement |
| --- | --- |
| `profile_name` | `collector_profile_name`, or a profile in `aws_config_file` |
| `profile_names` | `aws_config_file` with one `bloodhound_collect` profile per account |
| `org_role_name` / `org_role_session_name` | `collector_assumed_role_name` / `collector_assumed_role_session_name` |
| `region_name` | None; every enabled region is collected |
| `include_management_account` | None; management is always collected |
| `source_account` | `member_role_source = "source"`, plus `collector_profile_name` for the starting identity |
| `auto_generate_config` | Survey runs when `aws_config_file` is unset |
| `config_file` / `generated_config_dir` | `aws_config_file` for finished config; `source_config_file` for survey input. Survey output uses the standard location above. |
| `stop_after_config_generation` | `survey_only` |
