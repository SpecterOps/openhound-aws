<p align="center">
  <a href="https://specterops.io" target="_blank">
    <img alt="A project powered by SpecterOps - Creators of BloodHound" src=".github/GitHub-Header.png" width="100%" style="max-width: 100%;">
  </a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/OpenHoundLight.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/OpenHoundDark.svg">
    <img alt="Project logo" src=".github/OpenHoundDark.svg" width="25%" style="max-width: 100%;">
  </picture>
</p>

<h4 align="center">
  A BloodHound OpenHound extension for AWS
</h4>

<!-- Standard shields, please do not remove -->
<p align="center">
  <a href="https://slack.specterops.io"><img src="https://custom-icon-badges.demolab.com/badge/Slack-BloodHound%20Gang-4A154B?logo=slack&logoColor=fff" alt="Slack"/></a>
  <a href="https://reddit.com/r/SpecterOpsCommunity"><img src="https://img.shields.io/badge/Reddit-r/SpecterOpsCommunity-FF4500?logo=reddit&logoColor=white" alt="SpecterOps on Reddit"/></a>
  <a href="https://community.specterops.io"><img src="https://img.shields.io/badge/Discord-SpecterOps-%235865F2.svg?&logo=discord&logoColor=white" alt="SpecterOps on Discord"/></a>
  <a href="https://github.com/specterops"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fspecterops%2F.github%2Fmain%2Fconfig%2Fshield.json&style=flat" alt="Sponsored by SpecterOps"/></a>
</p>


<p align="center">
  <a href="https://x.com/SpecterOps"><img src="https://img.shields.io/twitter/follow/SpecterOps?style=social" alt="@SpecterOps on Twitter"/></a>
  <a href="https://www.linkedin.com/company/specterops/"><img src="https://custom-icon-badges.demolab.com/badge/LinkedIn-0A66C2?logo=linkedin-white&logoColor=fff" alt="Connect on LinkedIn"/></a>
  <a href="https://infosec.exchange/@specterops"><img src="https://img.shields.io/mastodon/follow/109314317500800201?domain=https%3A%2F%2Finfosec.exchange&style=social" alt="Connect on Mastodon"/></a>
</p>

---

## About
OpenHound is a standardized framework for building OpenGraph collectors and converters. Built on [DLT](https://dlthub.com/docs/intro) (Data Load Tool) and [Typer](https://typer.tiangolo.com/), it provides a consistent workflow for collecting, processing, and converting data from any source into BloodHound-compatible graphs. The OpenHound-aws extension collects AWS identity and authorization data and transforms it into attack-path nodes and edges for BloodHound.

[![Python Version](https://img.shields.io/badge/Python-3.13-brightgreen.svg)](#about)

## Architecture

openhound-aws merges the former AWSHound project into the OpenHound pipeline:

1. **Collect** (`openhound collect aws <raw-dir>`) — DLT resources gather raw
   AWS data per account: IAM `GetAccountAuthorizationDetails` (users, groups,
   roles, managed policies with documents, boundaries, tags), S3 (buckets,
   policies, ACLs, public-access blocks, ownership controls, tags, objects),
   KMS, Lambda, SSM, EC2, EKS (clusters, node groups, access entries, pod
   identities), CloudFormation, and Organizations (SCPs/RCPs/OU paths).
   Multi-account graphs are produced by running collect once per
   account/profile into per-account directories and merging the table
   directories.
2. **Preprocess** (`openhound preprocess aws <raw-dir>/aws lookup.duckdb`) —
   loads the raw tables into DuckDB, then runs the vendored **awshound
   engine** (`src/awshound`): the IAM policy-evaluation library (identity
   policies, boundaries, SCPs/RCPs, resource policies, trust policies,
   condition resolution), node parsers, ~150 edge processors, and meta-edge
   consolidation. The resulting graph is written back into the collection
   directory as the `graph_nodes` / `graph_edges` tables.
3. **Convert** (`openhound convert aws <raw-dir>/aws <graph-dir>`) — streams
   the precomputed graph tables out as BloodHound OpenGraph JSON. Node ids
   are colon-encoded ARNs (`arn_aws_iam__<account>_user/<name>`).

The `justfile` wraps the three phases. AWS credentials/parameters are passed
via DLT config, e.g. `SOURCES__SOURCE__AWS__PROFILE_NAME=myprofile` and
`SOURCES__SOURCE__AWS__S3_MAX_OBJECTS_PER_BUCKET=100`.

## Integration tests

`integration/` contains the end-to-end harness (migrated from AWSHound):
it deploys CloudFormation stacks of IAM/S3/KMS/SSM/EC2/Lambda/EKS test
fixtures, runs the full collect → preprocess → convert pipeline against the
live accounts, and validates the produced graph against
`integration/expected_graph.py` (policy-evaluation benchmark dimensions,
per-service attack paths, kind-registry coverage, and cross-account
invariants):

```bash
uv run python integration/runner.py --config integration/config.json --all -v
```

## Getting Started

- [Collected AWS resources](https://didactic-adventure-wrzl3gr.pages.github.io/sources/aws/resources/)
- [Getting started](https://didactic-adventure-wrzl3gr.pages.github.io/getting-started/)
- [CLI reference](https://didactic-adventure-wrzl3gr.pages.github.io/cli)


## Acknowledgments
openhound-aws incorporates the AWSHound engine — its IAM policy evaluation
library, graph builders, and integration test suite.
