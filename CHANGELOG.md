# Changelog

All notable changes to the OpenHound AWS collector. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/); `extension.yaml` is the version
source and `COMPATIBILITY.md` records the schema each release emits.

## [Unreleased]

## [0.4.1] - 2026-11-10

### Fixed

- BED-10507 Scheduled collections sent the graph to BloodHound Enterprise one
  envelope per request (about seven edges on a 32 GB host), tens of thousands
  of requests for a mid-sized organization. The conversion stage now buffers
  its load files so each ingest request carries about 10,000 edges. Envelope
  sizing and the collection and preprocessing writer settings are unchanged.

## [0.4.0] - 2026-10-31

### Added

- `extension/bundle/pz_rules.json` and `saved_queries.json`: the canonical
  Tier Zero rule and saved queries in the OpenGraph extension-bundle format,
  with stable `AWS_` keys and categories. The legacy loader files under
  `extension/saved_searches/` and `extension/privilege_zone_rules/` are
  generated from them (the rule file is now `tier-zero-account-roots.json`),
  and the integration suite checks generated copies for drift.
- BED-10235 Generate organization AWS profiles for cross-account collection.
- BED-10240 Retain SAML metadata in raw provider collection.
- Log the openhound-aws collector version at command and scheduler startup.

### Changed

- Emit schema v0.0.5 without the unused
  standalone inline-policy kind; preserve inline support data, principal
  policy documents and permission evaluation. Replace `AWS_CanGetParameter`
  with traversable `AWS_CanGetSSMParameter` for same-account IAM users/roles.
  Reads require known parameter metadata and, for every SecureString,
  a resolved Enabled or Updating key plus effective same-principal `kms:Decrypt`.
  Honor effective default AWS-managed-key decryption denies without requiring
  an extra identity Allow; retain both permission components. Missing key
  inventory or authorization suppresses the read. Resolve bare aliases and key
  IDs in the parameter's region/account; reject foreign or mismatched resolved
  keys so a second region cannot supply decryption evidence. Evaluate KMS
  prerequisites separately in the SSM forwarding context, preserve unresolved
  conditions, and record both SSM/KMS components. Update bounded saved queries.
  No legacy alias, dual emission or automatic stored-data migration is included;
  consumers must adopt the new name with the coordinated schema/collector pair.
  Tenant migration and legacy compatibility implementation remain deferred.

- The integration suite checks the collector against the AWS schema integration
  branch; released revisions pair with released schema assets.
- BED-10248 Explore panels use bounded shortest paths for controls and role
  assumptions; saved-query execution and matching corrected; trust-rewrite
  composite panel aligned with recorded evidence.
- Raise the `openhound` dependency to `>=0.4.1,<0.5`.
- Collection is driven by an AWS config: every `bloodhound_collect` profile is
  collected, and `bloodhound_organization_management` marks the profile that
  supplies Organizations data. Without `aws_config_file`, `collect` surveys the
  organization from `management_account_id` and writes the config. Breaking:
  survey configuration requires `member_role_source`: `source` preserves 0.3.x
  direct member assumptions; `management` chains through management. Any starting
  identity in the management account is used without an extra hop unless an
  explicit `management_role_name` requests a different role. `source_config_file`
  supplies read-only starting-profile input for mounted configurations.
  `aws_config_file` conflicts with explicitly configured survey settings.
  Credential settings are renamed or removed (see `docs/authentication.md`);
  every enabled region and the management account are always collected. Surveys
  log the resolved provider and root directive; collection ends with an account
  and skipped-profile summary.
- `extension/schema.json` synchronized with the Community schema v0.0.5
  (shortest-path panels and coordinated parameter changes).
- CI tests dev pushes and pull requests to main or dev. Image builds verify
  Cargo.toml against extension.yaml and the declared schema against the shipped
  schema copy.
- CI builds commit and branch images on pushes. Publishing a GitHub Release
  creates the git tag and retags the existing main image as :vX.Y.Z, :X.Y and
  :latest; prereleases receive only :vX.Y.Z. CI never creates git tags.

### Fixed

- S3 buckets whose `GetBucketLocation` returns the legacy value `EU` now use
  `eu-west-1` for the regional S3 client and emitted `Region`.
- Correct the AWS managed policy environment id.
- Organization collection no longer fails with AccessDenied when the source
  profile already is the management role; the role is not assumed again.
- A profile that fails to authenticate during collection is logged as an
  error and skipped, including the management profile (then without AWS
  Organizations data); `collect` fails when no profile authenticates instead
  of exiting 0 with nothing collected. Survey authentication failures still
  stop `collect`.
- The region-resolution docstring and docs list `AWS_DEFAULT_REGION` first,
  as botocore resolves it.

## [0.3.4] - 2026-02-27

Baseline for this changelog; see the git history for earlier changes.
