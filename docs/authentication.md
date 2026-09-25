# AWS authentication

The AWS collector uses the AWS SDK credential provider selected by its DLT
credentials. Configure one named profile, multiple named profiles, or an AWS
Organizations profile. The organization profile also supports a dedicated
source account that assumes roles directly in the management and member
accounts.

## Single and multiple profiles

Use `profile_name` to collect one account or `profile_names` to collect several
independent accounts. A profile may use any AWS SDK credential source supported
by boto3, including static credentials, AWS IAM Identity Center, or a role
profile defined in `~/.aws/config`.

```toml
[sources.source.aws.credentials]
profile_name = "production"
region_name = "us-east-1"
```

## Organization collection from the management account

Set `org_role_name` with a profile that resolves to the AWS Organizations
management account. The collector reads organization metadata with that
identity and assumes the named role in each active member account.

For this mode, `profile_name` may be omitted when the runtime provides AWS
credentials. The AWS SDK default credential chain can use environment
credentials, ECS container credentials, EKS Pod Identity container credentials,
or an EC2 instance profile. See [AWS runtime credentials](runtime-credentials.md)
for an example configuration.

```toml
[sources.source.aws.credentials]
profile_name = "management"
region_name = "us-east-1"
org_role_name = "OpenHoundCollectorRole"
org_role_session_name = "openhound-aws-org-collection"
include_management_account = true
```

`include_management_account` defaults to `false` in this mode. Set it to `true`
when the management account's resources must be collected as well.

## Organization collection from a dedicated source account

Use a dedicated source account when the collector runs outside the management
account. The configured profile must resolve to `source_account`. The collector
assumes the management role to enumerate the organization and collect the
management account, then assumes the member role directly from the source
identity for each active member account. It does not chain a member-account
assumption through the management account session.

```toml
[sources.source.aws.credentials]
profile_name = "security-tooling"
region_name = "us-east-1"
source_account = "999999999999"
management_account_id = "111111111111"
management_role_name = "ManagementCollectorRole"
org_role_name = "OpenHoundCollectorRole"
org_role_session_name = "openhound-aws-org-collection"
include_management_account = true
```

`management_role_name` defaults to `org_role_name`. When
`management_account_id` is omitted, the source identity needs
`organizations:DescribeOrganization` so the collector can find the management
account. Supplying the management account ID avoids that discovery call.

`include_management_account` defaults to `true` when `source_account` is set.
Set it to `false` only when you need organization metadata and member-account
collection without collecting management-account resources.

The source identity needs permission to call `sts:AssumeRole` for the
management and member roles. Each target role must trust that source identity.
The management role needs the AWS Organizations read permissions and collector
read permissions; each member role needs the collector read permissions.
