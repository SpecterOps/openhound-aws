# Changelog

All notable changes to the OpenHound AWS collector. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/); `extension.yaml` is the version
source and `COMPATIBILITY.md` records the schema each release emits.

## [Unreleased]

Reserved version: 0.4.0 (MINOR: the `openhound` framework floor moved to 0.4.x).

### Added

- BED-10235 Generate organization AWS profiles for cross-account collection.
- BED-10240 Retain SAML metadata in raw provider collection.

### Changed

- BED-10248 Explore panels use bounded shortest paths for controls and role
  assumptions; saved-query execution and matching corrected; trust-rewrite
  composite panel aligned with recorded evidence.
- Raise the `openhound` dependency to `>=0.4.1,<0.5`.
- `extension/schema.json` synchronized with the Community schema v0.0.4
  (Bedrock draft kinds and shortest-path panels).
- CI: tests run on `dev` pushes and pull requests to `main` or `dev`, with a
  job that verifies the schema copy against `bhe-extensions` and that
  `Cargo.toml` matches `extension.yaml`.
- CI: the image workflow resolves the version from `extension.yaml`, tags
  `vX.Y.Z` on `main` before building, refuses to overwrite a published image
  version, and pushes `:vX.Y.Z`, `:X.Y`, `:<sha>`, and `:latest`.

### Fixed

- Correct the AWS managed policy environment id.

## [0.3.4] - 2026-02-27

Baseline for this changelog; see the git history for earlier changes.
