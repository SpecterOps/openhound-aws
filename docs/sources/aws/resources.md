# Aws Resources

This page describes all DLT resources that are included as part the aws collector.

## About Resources

Resources are the individual extraction functions which are part of a DLT pipeline. Within the context of OpenHound, resources are functions that call individual API endpoints to fetch users, computers, roles etc. Each `@app.resource` represents a specific data item that can be extracted, transformed and loaded.

**As part of this collector:**

- Some resources return OpenGraph assets that can be loaded directly into BloodHound. These are wrapped with the @app.asset decorator;
- Other resources provide supplementary data used for enrichment, transformations or other supporting operations

Browse the resources below to understand what data is exported.

::: openhound.sources.aws.source
