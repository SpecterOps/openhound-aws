<p align="center">
  <a href="https://specterops.io" target="_blank">
    <img alt="A project powered by SpecterOps - Creators of BloodHound" src=".github/GitHub-Header.png" width="100%" style="max-width: 100%;">
  </a>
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
OpenHound is a standardized framework for building OpenGraph collectors and converters. Built on [DLT](https://dlthub.com/docs/intro) (Data Load Tool) and [Typer](https://typer.tiangolo.com/), it provides a consistent workflow for collecting, processing, and converting data from any source into BloodHound-compatible graphs.

The OpenHound-aws extension collects AWS organization, identity, resource, and permission data and transforms these into usable nodes and edges for BloodHound.

[![Python Version](https://img.shields.io/badge/Python-3.13-brightgreen.svg)](#about)

## Getting Started

- [AWS authentication](docs/authentication.md)
- [AWS permissions](docs/permissions.md)
- [AWS runtime credentials](docs/runtime-credentials.md)

Follow the OpenHound docs to get started:

- [OpenHound Documentation](https://bloodhound.specterops.io/openhound/overview)

## Python packages

Publishing a GitHub Release publishes `openhound-aws` to PyPI with one abi3
wheel per platform, each supporting CPython 3.13 and later:

- Linux (manylinux 2.17) AMD64 (`x86_64`) and ARM64 (`aarch64`)
- macOS ARM64 (Apple silicon) and x86_64 (Intel)
- Windows AMD64 (`x86_64`)

It also publishes a source distribution. Installing from it compiles the Rust
policy evaluator: it needs a C linker, and maturin downloads a Rust toolchain
if none is installed.

For a standalone wheel install, use a fresh directory and give uv an explicit
exclusion file. This keeps DLT's upstream `orjson` dependency out of the
environment and retains OpenHound's `meteorjson` compatibility shim.

```bash
uv venv --python 3.13
printf 'orjson\n' > orjson-excludes.txt
uv pip install --python .venv --excludes orjson-excludes.txt "openhound==0.6.2" openhound-aws
```

Wheel metadata cannot express the uv exclusion. Installers that resolve the
wheel without it can install upstream `orjson` through DLT.

## Container images

Publishing a GitHub Release also publishes Linux AMD64 and ARM64 images to
GitHub Container Registry:

- `ghcr.io/specterops/openhound-aws:<version>` starts the OpenHound scheduler.
- `ghcr.io/specterops/openhound-aws:<version>-cli` runs the OpenHound CLI.

For example, release tag `v0.5.0` produces image tags `0.5.0` and
`0.5.0-cli`. The newest stable release also updates `latest` and `latest-cli`.
Prereleases publish versioned tags without moving those aliases.

## Extension assets

The AWS extension assets are maintained under [`extension/`](extension/). The
directory contains the AWS OpenGraph schema, saved queries, and Privilege Zone
rules in the formats consumed by OpenHound and BloodHound. The committed
community bundle inputs are:

- [`extension/schema.json`](extension/schema.json)
- [`extension/bundle/saved_queries.json`](extension/bundle/saved_queries.json)
- [`extension/bundle/pz_rules.json`](extension/bundle/pz_rules.json)

The community extension bundle is built and validated by
[`extension-bundle.yml`](.github/workflows/extension-bundle.yml), using
[`build_extension_bundle.py`](.github/scripts/build_extension_bundle.py).

The frozen container build excludes the upstream `orjson` distribution and uses
OpenHound's `meteorjson` compatibility shim.
