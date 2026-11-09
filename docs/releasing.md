# Releasing the collector

This is the tagging contract for `openhound-aws`: what git tags exist, what
image tags land in ECR, and which event creates each one.
`.github/workflows/publish-image.yml` enforces it; this document is the
reason it looks the way it does. The collector is versioned together with
the AWS OpenGraph schema it emits; `COMPATIBILITY.md` records which collector
and schema versions were validated together. This file covers only this
repository's artifacts.

## The rule

**`main` is the integration line, not the latest release.** Every commit on
`main` is built and pushed to ECR, and every commit on `main` is expected to
be releasable, but publishing is a separate human act. `:latest` moves only
when a GitHub Release is published.

A push never releases. A bare pushed git tag never releases either: no
workflow reacts to it. The release event is **publishing a GitHub Release**
whose tag is `vX.Y.Z`; publishing creates the tag.
For a prerelease, mark the GitHub Release as a prerelease and use
`vX.Y.Z-rcN`, where `N` is a positive decimal integer without leading zeroes
(`rc1`, `rc2`, …). A bare `vX.Y.Z` is reserved for the full release.

## Tags

| Event | Git tag | ECR tags |
| --- | --- | --- |
| push to `dev` | none | `<sha>`, `dev` |
| push to `main` | none | `<sha>`, `main` |
| GitHub full Release published | the release's `vX.Y.Z` | `vX.Y.Z`, `latest` |
| GitHub *pre*release published | the release's `vX.Y.Z-rcN` | `vX.Y.Z-rcN` only; leaves `vX.Y.Z` unoccupied and does not move `latest` |

`<sha>` is the full commit SHA and is the image's identity. Everything else
is a name for one of those.

- `vX.Y.Z` and `vX.Y.Z-rcN` are immutable. The workflow refuses to overwrite
  either tag if ECR already holds it. Choose the next rc number for another
  prerelease; reserve a new version in both version files for another full release.
- Only `dev`, `main` and `latest` are moving pointers and are excluded from
  ECR tag immutability. `dev` and `main` serve integration deployments and
  smoke environments; `latest` follows full releases.
- Every other image tag is immutable: `<sha>` and every version-shaped tag,
  including `vX.Y.Z`, `vX.Y.Z-rcN` and `X.Y`, identify one definitive build
  forever. Any existing `X.Y` tag is a snapshot; this workflow no longer
  publishes `X.Y` tags. Anything that must be reproducible pins `<sha>`,
  `vX.Y.Z` or `vX.Y.Z-rcN`.

This is the `docker/metadata-action` convention (`type=sha`,
`type=ref,event=branch`, semver tags and `latest` only on a release) and the
push build uses that action so the shape is recognisable.

## Versions

`extension.yaml` `version` is the single source; `Cargo.toml` must equal it.
Both hold plain `X.Y.Z`, including during prereleases; the `-rcN` suffix
belongs only to the GitHub Release's git tag and its ECR tag. Every build
checks both files, so a mismatch fails at push time rather than at release time.

Because `main` is always expected to be releasable, the bump happens at the
*front* of the work. A task that warrants a new version updates
`extension.yaml`, `Cargo.toml`, the `CHANGELOG.md` `[Unreleased]` section
and `COMPATIBILITY.md` in its own PR into `dev`. Later tasks in the same
train reuse that reserved version, raising it only when they need a higher
bump class.

`extension.yaml` also declares the AWS OpenGraph schema the collector emits
(`schema.name`, `schema.version`). That is a declaration, not a second
source: the schema itself is `extension/schema.json`, a verbatim copy of the
published schema at that version, and every build fails if the declaration
and the copy disagree. The pair is stamped into the image as the label
`io.specterops.openhound.schema` (for example `SOAWS/v0.0.5`), so a running
image answers which schema it emits without consulting the repository. The
dependency runs one way — the collector declares the schema it needs, the
schema never lists collectors — and `COMPATIBILITY.md` records which pairs
were validated at each release.

Every push to `main` checks that `v$(version)` does not already exist as a
git tag. That catches the one way `main` stops being releasable: the version
on `main` has already shipped and nobody reserved the next one.

The version on `main` is a reservation for the next full release. Immediately
after a full release is published, `main` still carries the released version.
The first subsequent merge into `main` must carry the next reservation in
both `extension.yaml` and `Cargo.toml`, even if the change is unrelated to
releasing. Otherwise the gate fails with `v<version> is already released at
<sha>; bump extension.yaml so main stays releasable`. This makes a post-release fix
declare itself as the next patch version instead of silently reshipping a
released number.

A suffixed prerelease does not require that bump: after publishing
`v0.4.0-rc1`, `refs/tags/v0.4.0` still does not exist. The gate checks that
exact bare tag, so pushes to `main` can continue reserving `0.4.0` until GA.
The prerelease occupies neither the bare git tag nor the bare ECR tag.

## Cutting a release

1. Release preparation lands in `dev` first: the changelog's
   `## [Unreleased]` becomes `## [X.Y.Z] - YYYY-MM-DD`, the
   `COMPATIBILITY.md` row is added with the schema version this build emits
   and the integration-suite commit that validated the pair.
2. CI on `dev` tests the candidate and builds `:<sha>` / `:dev`.
3. Open the `dev` → `main` PR, get it reviewed, and merge it with a merge
   commit. CI on `main` verifies the version is not already released and
   normally builds `:<sha>` / `:main` afresh for the new merge commit. Its
   digest need not equal the `dev` smoke image's digest. If that exact commit
   already has a SHA image, CI reuses it instead of rebuilding.
4. Publish a GitHub Release on `main` with tag `vX.Y.Z`, where `X.Y.Z`
   equals `extension.yaml` at that commit. For a prerelease, use
   `vX.Y.Z-rcN` and mark it as a prerelease; for example, `v0.4.0-rc1`.
   Bare prerelease tags, `rc0`, `rc01`, `beta` suffixes and suffixed full
   releases are rejected. Leave the body empty.
5. CI retags the existing `main` image — no build runs — and writes the
   Release body from `CHANGELOG.md`: the `## [X.Y.Z]` section followed by the
   `COMPATIBILITY.md` row for `X.Y.Z`. Prereleases use these same plain-version
   records and publish only their full rc tag. Digest identity holds from
   the existing main SHA image to the release.
6. After full-release publication, reserve the next version in both version
   files through `dev`, so the first subsequent merge into `main` carries
   that reservation. A fix normally reserves the next patch version. After
   a suffixed prerelease, keep the current reservation for GA.

The job fails without touching ECR if the release tag and `extension.yaml`
disagree, the tagged commit is not on `main`, `main` has no build for it,
`CHANGELOG.md` has no dated `## [X.Y.Z]` section or still has entries under
`[Unreleased]`, or `COMPATIBILITY.md` has no row for `X.Y.Z` naming the
schema the build declares.

## Changelog

`CHANGELOG.md` follows Keep a Changelog and is the source of the release
notes, not a by-product of them. Every change adds its entry under
`## [Unreleased]` in the same pull request, so the changelog is written by
the people who made the changes while they remember why. Release
preparation renames that section to `## [X.Y.Z] - YYYY-MM-DD`. The Release
body on GitHub is generated from that section by CI at publish time, so the
two cannot drift, and a version with no section cannot be published.

## Where this deviates from the common pattern, and why

Each choice below is a departure from what most repositories do. The reason
is stated so it can be re-judged when circumstances change; if a reason stops
holding, revert to the common pattern rather than keeping the deviation.

### Release trigger: `release: published`, not `push: tags: v*`

The common pattern publishes when a `v*` tag is pushed. This repository
publishes when a GitHub Release is published.

Reason: a release here is not just a version marker. The release process
produces notes, a compatibility row and a validated candidate, and the
Release object is where the notes live and where a prerelease is declared.
Keying publication to the Release means a `vX.Y.Z` image cannot exist without
those, and the prerelease flag can gate `:latest` without a naming
convention. A tag push carries none of that. The cost is one extra click over
pushing a tag. The common pattern with a tag ruleset restricting who creates
`v*` tags would cover the access concern equally well; it would not cover the
notes-and-prerelease concern, which is the one that matters here.

### Prereleases require `-rcN` while the source version stays plain

The common pattern puts a prerelease suffix in the package version. Here
`extension.yaml` and `Cargo.toml` keep `X.Y.Z`; only the Release tag and
ECR tag carry `-rcN`, with `N` matching `[1-9][0-9]*`.

Reason: preview publication must not consume the immutable `vX.Y.Z` reserved
for GA or trip the exact bare-tag gate on `main`. Keeping the single plain
source version lets release candidates and GA describe the same collector
contract without a version bump just to remove a suffix. The tradeoff is
that the version reported by the image does not distinguish an rc from GA;
use its immutable rc tag or commit SHA. Only the rc naming convention is
accepted, and the GitHub prerelease flag must agree with it.

### Releases retag the `main` image instead of rebuilding

The common pattern rebuilds the image on the tag event. This repository
points the release tags at the manifest `main` already pushed as `:<sha>`,
with `docker buildx imagetools create`.

Reason: the image that ships should be the exact digest that has been running
as `:main` in integration deployments since the merge, not a fresh build that
can differ because a base image moved or a build step behaved differently on
the day. It also means a release cannot fail for build reasons: by the time
the Release is published the artifact already exists, and the job only
verifies and renames. The cost is a constraint: a release can only point at a
commit `main` has already built, and the job enforces that.

The guarantee is precise: digest identity holds from the `main` build to the
release. The `dev` → `main` promotion uses a reviewed PR with a merge commit.
That new commit normally gets a fresh build on `main`, so its digest need not
equal the `dev` smoke image's digest, even for the same tree. Existing SHA
images are reused on reruns and manual dispatches. This reuse does not change
the chosen merge-commit promotion policy.

### The image carries the plain `X.Y.Z` on every branch

The common pattern bakes a per-branch version string such as
`0.4.0-dev.<sha>` into non-release builds. Here every build, on every branch,
reports the plain `X.Y.Z` from `extension.yaml`.

Reason: the version answers "which collector contract and schema does this
implement", and that is the same for every build of a given tree. Which build
it is lives in the `org.opencontainers.image.revision` label and the
`:<sha>` tag, which `docker/metadata-action` sets. Keeping one version string
also keeps the `dev` and `main` builds of the same tree identical in their
build arguments, so the only thing that distinguishes them is the commit.

### CI never creates git tags

The previous workflow created `vX.Y.Z` on every push to `main`. That was the
real departure from convention, and it is gone: it forced every merge to
`main` to be a release and made a merge with an unbumped version fail CI.
Release tooling that does create tags (release-please, semantic-release)
gates it behind a release PR a human merges, which is the same decision
point as publishing a Release here.
