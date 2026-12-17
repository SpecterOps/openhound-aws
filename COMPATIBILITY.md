# Compatibility

One row per collector release: the AWS schema version the collector emits, the
BloodHound release the pair was validated against, and the integration-harness
commit that validated it. Before updating a tenant's schema, confirm the
collector running for that tenant appears in a row with the target schema
version.

The schema the current source emits is declared in `extension.yaml`
(`schema.version`) and enforced against `extension/schema.json` on every
build; a row here records the pair at the moment a version was released. Rows
are added as part of release preparation. The BloodHound column reads `pending` until the pair has been validated
against a named release.

| Collector | Schema | BloodHound validated | Harness commit | Date |
| --- | --- | --- | --- | --- |
| 0.3.4 | v0.0.3 | pending | 4725882 (harness `main`; pins openhound-aws f02ef94, bhe-extensions 7c9a1fb) | 2026-10-28 (backfilled from `main`) |
| 0.4.0 | v0.0.5 | pending | 79ec201ade23eb2c1ddf0cbf338b81d2f5a6c42f | 2026-10-31 |
| 0.4.1 | v0.0.5 | pending | 9e3a51af194f (harness `dev`; live run manual-20261110T202642Z) | 2026-11-10 |
| 0.5.0 | v0.0.6 | pending | pending | 2026-11-23 |
| 0.5.1 | v0.0.6 | pending | b6d5de7 (harness dev; live run manual-20261202T224012Z: standard 2630/2630, auth matrix 91/91) | 2026-12-03 |
| 0.5.2 | v0.0.6 | pending | 2b8c3ed700c4 (AWSHound-Integration-Tests dev; live run manual-20261204T145619Z: standard 2630/2630; pins openhound-aws 9da47f1ad1e9, bhe-extensions aws 2f3b6c6b4d2e; auth matrix not run for this pair) | 2026-12-04 |
| 0.5.5 | v0.0.6 | pending | 2b8c3ed700c4c8dff6a300bd67ad52d0ffc65503 | 2026-12-17 |
