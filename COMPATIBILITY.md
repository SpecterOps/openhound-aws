# Compatibility

One row per collector release: the AWS schema version the collector emits, the
BloodHound release the pair was validated against, and the integration-harness
commit that validated it. Before updating a tenant's schema, confirm the
collector running for that tenant appears in a row with the target schema
version.

Rows are added by the release-prep task (`/workspace/docs/release-process.md`
§6). The BloodHound column reads `pending` until the pair has been validated
against a named release.

| Collector | Schema | BloodHound validated | Harness commit | Date |
| --- | --- | --- | --- | --- |
| 0.3.4 | v0.0.3 | pending | 4725882 (harness `main`; pins openhound-aws f02ef94, bhe-extensions 7c9a1fb) | 2026-10-28 (backfilled from `main`) |
