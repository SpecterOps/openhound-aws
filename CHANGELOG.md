# Changelog

All notable changes to the OpenHound AWS collector. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/); `extension.yaml` is the version
source and `COMPATIBILITY.md` records the schema each release emits.

## [Unreleased]

### Added

- SAML data for every collected account (see `docs/saml.md`). The collector
  checks the metadata of each IAM SAML provider during collection, adds six
  properties to the `AWS_SAMLProvider` node, and writes `SAML_*` nodes and edges
  for each role trust that grants `sts:AssumeRoleWithSAML` exactly. The shared
  `openhound-saml-producer` library builds them. The new runtime dependencies
  are `cryptography`, `defusedxml` and `openhound-saml-producer==0.5.0rc9`.

### Changed

- The `AWS` source kind is added by each `AWSNode` instead of by the app, so
  the shared SAML nodes keep exactly their own kind and the `SAML` source kind.
  The kinds of every AWS node are the same as before.
- `openhound>=0.6.1` is the minimum OpenHound version. OpenHound 0.6.1 does not
  write the `traversable` edge property. The collector and its tests do not
  depend on that property. The `is_traversable` edge property of this collector
  is not changed.
- OpenHound 0.6.1 replaces `orjson` with `meteorjson`. `pyproject.toml` keeps
  `orjson` out of the lock file with `exclude-dependencies = ["orjson"]`. To
  confirm that the `orjson` package is not installed, run
  `uv pip show orjson` in the locked environment. The command must report that
  the package is not found. `import orjson` loads `meteorjson`.
- The container image runs the Python of its virtual environment, as the
  OpenHound core image does. It uses a Python that uv installs, in a
  distroless `cc` image. A Rust build stage compiles the native policy
  evaluator.

## [0.5.4] - 2026-12-09

### Changed

- Releases now publish one abi3 wheel per platform that supports CPython 3.13
  and later: Linux AMD64 and ARM64, macOS ARM64 and x86_64, and Windows x86_64.
  Installing on these platforms, or on Python 3.14, no longer builds the Rust
  extension from source.
- Development, test, type-check and docs tools (`mypy`, `pytest`, `ruff`,
  `pre-commit`, `zensical`, `mkdocstrings-python` and `boto3-stubs`) moved from
  the package's runtime dependencies to the `dev` dependency group, so they are
  no longer installed with the extension.
- Wheel builds, smoke tests and distribution checks moved to a reusable
  `Build distributions` workflow that releases call and maintainers can run
  manually on a branch.

### Fixed

- Preprocessing and conversion no longer fail on macOS and Windows while sizing
  memory budgets. Host available memory now comes from `psutil` (already an
  OpenHound dependency) instead of the Linux-only `SC_AVPHYS_PAGES`; Linux
  `/proc/meminfo` and cgroup limits still apply.

## [0.5.3] - 2026-12-09

### Changed

- Publishing a GitHub Release now uploads CPython 3.13 Linux wheels for AMD64
  and ARM64 plus a source distribution to [PyPI](https://pypi.org/project/openhound-aws/),
  then publishes multi-architecture images to [GHCR](https://github.com/specterops/openhound-aws/pkgs/container/openhound-aws)
  using the shared OpenHound workflow.
- Removed the OpenHound dependency's `<0.5` cap, relaxed the `boto3`, `boto3-stubs`, and `httpx2` pins.

## [0.5.2] - 2026-12-04

### Changed

- Regional collection now completes one account-region at a time, including
  deferred reads and cleanup, before starting the next. The collection scope
  is unchanged: all regions enabled for each account are collected.

### Fixed

- Ordinary collection errors, including exhausted connection or read timeouts,
  non-permission AWS API errors, unexpected exceptions, malformed records and
  cleanup failures, no longer abort the whole run as they could in 0.5.1.
  Each failure is logged once without a traceback, with operation, account,
  region and resource context, and only the affected resource or scope is
  marked partial. Data already collected is retained and independent items,
  reads, services, regions and accounts continue. Failed pagination retains
  earlier pages without restarting the failed iterator. The run ends with an
  `AWS failed collection calls:` summary. Permission denials were already
  recoverable in 0.5.1; survey failures still stop collection.
- Network error messages now direct users to check connectivity rather than
  suggesting that they refresh credentials.

### Known limitations

- When a run cannot proceed and has no usable data, it is reported `FAILED`
  and nothing is uploaded. The OpenHound 0.4.2 scheduler still prints its own
  traceback for that failure.

## [0.5.1] - 2026-12-03

### Changed

- The schema display name is now `AWS Extension (by SpecterOps)`.

### Fixed

- BED-10736 A permission denial during collection no longer ends
  the run: the denied call is logged at INFO, the affected resource is skipped,
  and the run ends with an `AWS failed collection calls:` inventory. Survey
  permission failures remain fatal. In 0.5.0, the first denied listing call
  aborted the whole collection.

## [0.5.0] - 2026-11-23

Install schema v0.0.6 before rolling out this collector: edge descriptions
and exploitation guidance now come from the schema, not from collected data.

### Added

- BED-10656 Managed policies have an Attached Principals panel: an Explore
  link, selected by the full policy ARN, to the users, groups and roles the
  policy is directly attached to across the collected accounts, capped at 500
  paths. A policy without an ARN shows an explanation instead. Principals that
  only inherit the policy through a group, and permissions-boundary
  references, are not listed.
- BED-10657 `collect`, `preprocess`, `convert` and the scheduler end with an
  actionable message when AWS, the network, the configuration or the input is
  at fault, instead of a traceback or a run that reports success. Messages
  carry no credentials or response bodies; the failing location is logged at
  DEBUG. Configuration is checked before work starts, and the scheduler names
  a missing or blank BloodHound Enterprise setting at startup. File output
  does not require those settings.

### Changed

- BED-10620 Emit schema v0.0.6. Description and Exploitation guidance for the
  37 traversable edge kinds is stored in schema Markdown panels, and newly
  collected edges no longer carry `Description` or `Exploitation` properties.
  Composite Views, instance evidence and prerequisite mappings are unchanged.
  Properties on previously ingested edges are not removed; the panels ignore
  them.
- BED-10657 `boto3`, `botocore`, `s3transfer` and `urllib3` log records are
  suppressed during AWS commands, because they can contain signed headers and
  response bodies. Validation errors no longer echo the rejected value.

### Fixed

- BED-10621 Traversable primitive edges showed a Composite View section that
  led back to the same edge. The section is removed from the 22 kinds that
  are not composites, including `AWS_CanGetSSMParameter`; the 15 composite
  kinds keep theirs.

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
