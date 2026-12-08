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
OpenHound is a standardized framework for building OpenGraph collectors and converters. Built on [DLT](https://dlthub.com/docs/intro) (Data Load Tool) and [Typer](https://typer.tiangolo.com/), it provides a consistent workflow for collecting, processing, and converting data from any source into BloodHound-compatible graphs. The OpenHound-aws extension collects AWS IAM resources and transforms these into usable nodes and edges for BloodHound.

[![Python Version](https://img.shields.io/badge/Python-3.13-brightgreen.svg)](#about)

## Getting Started

- [Collected AWS resources](https://didactic-adventure-wrzl3gr.pages.github.io/sources/aws/resources/)
- [Getting started](https://didactic-adventure-wrzl3gr.pages.github.io/getting-started/)
- [CLI reference](https://didactic-adventure-wrzl3gr.pages.github.io/cli)
- [AWS authentication](docs/authentication.md)
- [AWS runtime credentials](docs/runtime-credentials.md)

## Python packages

Publishing a GitHub Release publishes `openhound-aws` to PyPI with:

- a CPython 3.13 manylinux AMD64 (`x86_64`) wheel
- a CPython 3.13 manylinux ARM64 (`aarch64`) wheel
- a source distribution

## Container images

Publishing a GitHub Release also publishes Linux AMD64 and ARM64 images to
GitHub Container Registry:

- `ghcr.io/specterops/openhound-aws:<version>` starts the OpenHound scheduler.
- `ghcr.io/specterops/openhound-aws:<version>-cli` runs the OpenHound CLI.

For example, release tag `v0.5.0` produces image tags `0.5.0` and
`0.5.0-cli`. The newest stable release also updates `latest` and `latest-cli`.
Prereleases publish versioned tags without moving those aliases.

## Extension assets

`extension/bundle/pz_rules.json` and `extension/bundle/saved_queries.json` are the
canonical Privilege Zone rules and saved queries, in the OpenGraph
extension-bundle format. Everything else is generated from them; edit only these
two files, commit, then regenerate:

- `extension/saved_searches/` and `extension/privilege_zone_rules/`: the legacy
  files OpenHound's `searches` and `rules` commands upload.
- `bhe-extensions/bundles/aws/`: the copies, with provenance, that the BloodHound
  Enterprise bundle `SOAWS-v<version>.zip` is built from.

```bash
/workspace/scripts/check-extension-assets --fix
```

CI fails when a generated copy differs from these files.

## Acknowledgments
TODO
See CHANGELOG.md for release history.
See COMPATIBILITY.md for the supported BloodHound and OpenHound versions.
