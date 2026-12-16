# SAML data

The collector writes SAML data for AWS IAM role federation. It reads the data
with the same AWS configuration as the rest of the collection. No second
credential setup exists.

## One configuration covers all accounts

Collection reads every profile of the AWS config file that has
`bloodhound_collect = true`. An organization survey writes that file (see
[AWS authentication](authentication.md)). For each of these accounts, the
collector reads the SAML providers (`iam:ListSAMLProviders` and
`iam:GetSAMLProvider`) and the role trust policies. Those reads are in the
[collector policy](openhound-collector-policy.json). The SAML data therefore
covers each account that you collect. It does not cover an account that you do
not collect.

Collect again after you update the collector. Raw data that an earlier version
wrote has no SAML provider checks, so it gives no SAML service providers.

## What the collector writes

For each SAML provider, the `AWS_SAMLProvider` node holds the result of the
provider metadata checks. The node starts the `SAML_Implements` edge. The
`AWS_Account` node that contains it is the platform root.

| Property | Type | Source |
| --- | --- | --- |
| `normalization_status` | string | `complete`, or a status that starts with `withheld_`. Only a complete provider supports a route. |
| `issuer_entity_id` | string | The `entityID` of the IdP metadata, exactly as written |
| `signing_certificate_fingerprints` | list of strings | SHA256 fingerprints of the signing certificates in the metadata |
| `metadata_sha256` | string | SHA256 of the metadata document that `GetSAMLProvider` returned |
| `metadata_valid_until` | string | The `validUntil` text of the metadata. The collector records it and does not enforce it. |
| `signing_certificate_not_after` | string | The latest end date of the signing certificates. The collector records it and does not enforce it. |

The public metadata XML stays in the raw collection files. The graph holds
certificate fingerprints, not certificates.

For each role, SAML provider and sign-in URL that a role trust policy grants,
the collector also writes these nodes and edges. The shared
`openhound-saml-producer` library builds them. The `SAML_*` schema belongs to
`openhound-saml`.

- A `SAML_ServiceProvider` node, with the edges `SAML_Implements`,
  `SAML_TrustsIssuer`, `SAML_HasAssertionConsumerService`,
  `SAML_HasAccount`, `SAML_HasAccountResolutionRule`,
  `SAML_UsesAccountResolutionField` and `SAML_HasAccountResolutionValue`.
  `SAML_HasAccount` ends at the existing `AWS_Role` node.
- A `SAML_Issuer`, a `SAML_AssertionConsumerService` and a
  `SAML_AccountResolutionField` node.
- Three `SAML_AccountResolutionRule` nodes. AWS documents no NameFormat for the
  Role attribute, so one rule exists for each standard NameFormat.

The nodes belong to the account of the role. The management account of the
organization owns the shared console sign-in URL (`acs_owner_environmentid`).
The collector takes it from the organization data that it already collects.
Without organization data, the correlator keeps the account that the collector
wrote.

The collector does not write a sign-in path. `openhound-saml` derives the paths
from these facts and the IdP data.

## Which role trusts count

Preprocessing makes the decision, in one SQL file
(`src/openhound_aws/sql/97_saml_role_targets.sql`). The rules fail closed: a
role trust writes SAML data only when all of these are true.

- The trust policy has no `Deny` statement. A `Deny` can override any `Allow`.
- The statement is an `Allow` with only a `Principal`, an `Action` and a
  `Condition`.
- The action names `sts:AssumeRoleWithSAML` exactly, with no wildcard.
- The principal is a `Federated` SAML provider in the same account as the role.
  The provider must have the status `complete`.
- The only condition is one `StringEquals` test of `saml:aud` against an AWS
  console sign-in URL. The URL is `https://signin.aws.amazon.com/saml` or
  `https://<region-code>.signin.aws.amazon.com/saml`.

Other `Allow` statements of the same role do not stop a supported statement.

The sources are the AWS IAM User Guide pages
"[Configure SAML assertions for the authentication response](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html)"
(the Role attribute and the sign-in URL),
"[Enabling SAML 2.0 federated users to access the AWS Management Console](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-saml.html)"
(the `saml:aud` condition, and the rule that the provider is in the account of
the role) and
"[Create a SAML identity provider in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml.html)"
(AWS does not check the expiry of the metadata or of its certificates).

The first release covers commercial AWS console sign-in and unencrypted
assertions. A provider that requires encrypted assertions, or that is past its
IAM `ValidUntil`, has a `withheld_` status.

The rules read the trust policy from the collected role record. That record
keeps only the elements that the collector models: `Sid`, `Effect`,
`Principal`, `NotPrincipal`, `Action`, `NotAction` and `Condition`. Any other
element of a trust statement does not reach the rules.

## Bad data

One bad object never stops the collection or the conversion. The collector
logs the object and skips it.

- A provider with a missing, unreadable or unsupported metadata document gets
  the status `withheld_invalid_or_unsupported_metadata`. The collector logs the
  failure with the provider ARN. Its roles get no SAML service provider.
  The other providers and accounts continue.
- A role trust that preprocessing does not accept is logged with the role ARN
  (`aws_saml_target_withheld`). The role keeps its AWS nodes and edges.
