# Private candidates and owner-operated releases

The primary repository is private git.manymath.com. Keep the Rust workspace
together: the protocol, node engine, native service and FFI share tests and
release coordination. The six unpublished Cargo packages now use `manytier-*`
identities. Existing source directories, dependency aliases, Rust library target
names, C symbols and native library names remain compatible.

## Private validation

`.gitea/workflows/ci.yml` runs on pushes to main and `maintenance/**`, on `v*`
tags and by manual dispatch. Every job first checks that it runs on
git.manymath.com as `sneurlax/manytier`. Main and maintenance branches run the
Rust (format, clippy, tests with `--locked`, private crate archives), audit/fuzz,
WASM/WASI and Linux Flutter gates, plus the ManyTier.com font notice check
(`apps/ManyTier.com/tool/verify_site.sh`). The two Flutter jobs fail unless the
framework on the runner is Flutter 3.47.2 with Dart 3.13.2. Tags and manual
dispatch also build Docker and Linux binary candidates. Those artifacts remain
private. `.gitea/workflows/interop.yml` is manual dispatch only. Native macOS extension activation, live TUN and
Shadow interoperability need their respective environments; skipped tests are
not evidence that those behaviors work.

Shared host runners use provisioned SDKs and a per-job CARGO_HOME. Do not restore
SDK installers or rust-cache cleanup actions: their post-actions can remove
provisioned binaries from the shared host. Privileged interop has its own manual
workflow and required prerequisites.

The Docker builder uses Rust 1.94, `rust-toolchain.toml` and the Gitea workflow
pin Rust 1.94.0 (`RUSTUP_TOOLCHAIN`), and every cargo build in the Dockerfile and
the Gitea workflow passes `--locked`; musl needs
`CC_x86_64_unknown_linux_musl=musl-gcc`. Build a fresh candidate from the reviewed
commit and verify its local API, secret-file permissions and SIGTERM shutdown.
The image is not published to a registry.

The declared Rust 1.85.1 minimum was checked once on Linux with
`cargo check --locked --workspace --all-targets --all-features` after the crate
identity change; it is not part of current CI, so recheck it before relying on it. Registry dependencies in that locked graph declare minimum
versions no higher than Rust 1.85. This is Linux compilation evidence; current
CI, packaging and cross-platform release builds use Rust 1.94.0.

## Public owner phase

Only the owner mirrors source to GitHub or uploads packages/artifacts. Before
that phase, review the immutable commit, licenses, public metadata, candidate
checksums and target coverage. Mirror dependencies before consumers. Private
Gitea URLs must not become public binary-download URLs.

Two GitHub workflows are prepared and dormant until the source is mirrored.
`.github/workflows/ci.yml` runs on pushes and pull requests to main with Rust
1.94.0 and `--locked` on every cargo build and check. The release template
`.github/workflows/release.yml` accepts only manual dispatch with an
existing `release_tag`, and only on `github.com` for `ManyMath/ManyTier`. Tag pushes do not publish. `create_draft_release` defaults
to false and separately controls creation of a public-hosted draft. The template
has not been executed on GitHub during private preparation. The owner must test
it after mirroring before relying on it. Only the publish job receives write
permission. Windows CLI releases are excluded until a native service backend
exists. Intel macOS uses `macos-15-intel`, listed in the
[GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

The CLI version comes from its Cargo manifest; keep a future public tag and
binary version consistent. No public release tags, registry releases, yanks or
deprecations are created by this private maintenance work. Private candidate tags
may be used for validation.

## Private crate candidates

The packages are `manytier-crypto`, `manytier-protocol`, `manytier-node`,
`manytier-service`, `manytier-ffi` and `manytier-cli`, all at initial version
0.1.0, and none is published. Read-only crates.io checks on 2026-10-28 and again
during the November 2026 maintenance run found neither these names nor the previous six `zerotier-*`
package names. This does not reserve a name; run
`python3 tools/check_crate_names.py` right before publishing. It queries the
crates.io API for all twelve names with a neutral User-Agent, prints one line per
name, and exits 0 only if every name is free (1 if any is taken, 2 if a lookup
failed). This is project identity
clarification, not a legal finding about the former names.

Internal dependencies have both a version constraint and local path. The
`zerotier-*` dependency keys are deliberate Rust import aliases for the renamed
packages. Library targets keep their `zerotier_*` names, particularly the
`zerotier_ffi` native basename; the command remains `manytier`.

Run `python3 tools/package_candidates.py --output /tmp/manytier-crates-candidate`
with Python 3.11+ and the provisioned Rust 1.94 toolchain. Use a fresh output
directory; `--allow-dirty` is available for review candidates and is recorded in
the evidence. Cargo packages and verifies the six workspace packages together,
using its local staged dependency resolution. The gate checks the actual archive
licenses, notices, normalized versioned dependencies and exact bundled planet
fixture. This proves private archive closure, not that registry dependencies
already exist. No package is uploaded.

Owner publication order is `manytier-crypto`, `manytier-protocol`,
`manytier-node`, then `manytier-service` and `manytier-ffi`, then `manytier-cli`;
wait for each crate to appear in the registry index before publishing the ones
that depend on it.
Mirror the reviewed source manually before publishing: package repository
metadata points to the public GitHub mirror, while git.manymath.com remains the
primary backend. Verify the upstream planet fixture's redistribution provenance
and terms documented in NOTICE before public release. Preserve its current bytes
and default bootstrap behavior during packaging; do not silently replace it.

The macOS app and packet-tunnel extension need development/distribution signing
for their NetworkExtension entitlement. An unsigned `xcodebuild` with
`CODE_SIGNING_ALLOWED=NO` can verify compilation and RunnerTests, but does not
validate VPN activation or a deployable signed app. Record SDK-generated project
migrations separately from application source fixes.

## Dart package candidates

The Dart packages follow the pure-Dart-core plus Flutter-plugin layout of the
other ManyMath native packages. A pub workspace at the repository root holds
`packages/zerotier`, `packages/zerotier_flutter` and the plugin's example; the
ManyTier app in `apps/ManyTier` resolves on its own and depends on both by
path. Both packages are at 0.0.2. `zerotier` 0.0.2 is already published on
pub.dev (2026-11-02); `zerotier_flutter` 0.0.2 is prepared and not yet
published. The root `pubspec.lock` and `apps/ManyTier/pubspec.lock` are tracked,
as are `Cargo.lock` and `fuzz/Cargo.lock`; resolve the app with Flutter 3.47.2
and `flutter pub get --enforce-lockfile`, and do not commit the
`generated_plugins.cmake` or `analysis_options.yaml` edits that `pub get` may
make in the app.

- `zerotier` is pure Dart: the HTTP control client and the embedded-node FFI
  bindings. Version 0.0.2 replaced the 0.0.1-dev.1 placeholder published from the
  former github.com/ManyMath/zerotier-dart repository.
- `zerotier_flutter` is a cargokit FFI plugin for Android, iOS, Linux, macOS
  and Windows that depends on a hosted `zerotier: ^0.0.2` and re-exports it.
  Its `rust/` directory is generated, gitignored and published:
  `python3 tools/zerotier_dart_package.py stage` copies the tracked sources of
  the FFI, crypto, protocol and node crates into a standalone Cargo workspace
  rooted at `manytier-ffi` (the package cargokit builds), prunes the
  repository `Cargo.lock` without changing any version or checksum, and
  checks that `cargo tree` reports the same features for `manytier-ffi` as
  the repository workspace. Edit only the originals under `crates/`, and run
  `stage` before the first native Flutter build of the app or the example.
- `packages/zerotier_flutter/cargokit` is the same pinned Cargokit export the
  other ManyMath plugins vendor. `python3 tools/cargokit_sync.py --manifest
  tools/cargokit/manifest.json --source <fork clone> --check
  packages/zerotier_flutter/cargokit` verifies it; `tools/cargokit/README.md`
  describes updates. Its `VENDOR_PROVENANCE.json` names the private fork as
  the export source, and that file is published.
- No precompiled binaries are configured, so every consumer build compiles
  the Rust sources. `stage` writes `rust/cargokit.yaml` so cargokit passes
  `--locked`, and `rust/src/STAGED_TREE_SHA256` so cargokit's build cache key,
  which hashes only `src/` and the root manifests, changes with the member
  crates too. Before ever enabling precompiled binaries, note that the
  vendored Cargokit names uploaded artifacts after the package
  (`manytier-ffi`) but downloads them by library name (`zerotier_ffi`).
- iOS and macOS builds go through the plugin's podspecs. The example commits
  its Podfiles and CocoaPods xcconfig includes, so `flutter pub get` on a Mac
  leaves it unchanged. The ManyTier app commits its Podfiles, Podfile.locks
  and CocoaPods integration too, and targets macOS 12.0 and iOS 15.0. Its
  macOS PacketTunnel extension uses its own xcconfigs, which leave out the
  Pods settings so the extension does not link the plugin framework it never
  calls.
- Both archives keep `resolution: workspace`, as the other ManyMath packages
  do. Consumers that depend on them are unaffected, but the plugin's example
  only resolves inside this repository's workspace.

`python3 tools/zerotier_dart_package.py verify --output <fresh dir>` stages,
runs `dart pub publish --dry-run` and writes the exact upload archive with
pub's `--to-archive` for both packages, then extracts them. It checks each
archive against an allowlist, the plugin's cargokit files against their
pinned hashes, and its `rust/` against the staged tree. A Dart consumer
depending only on the extracted `zerotier` builds the library with cargo from
the extracted plugin's `rust/` and runs `tools/zerotier_dart_consumer`: the
HTTP client against a local `manytier service`, real native operations, both
examples and a `dart compile js` of the browser-safe entry points. A fresh
`flutter create` app depending only on the two extractions then builds for
the host desktop, and an integration test loads the bundled library without
any path or environment variable and runs a node. The gate requires the
library in the platform's app bundle; only on Linux does the test also prove,
from `/proc/self/maps`, that the mapped library is the bundled one. Pub runs with an empty home
and credential store; nothing is uploaded. Any skipped, crashed or failing
consumer test fails the gate. `consume --archive <zerotier> --plugin-archive
<zerotier_flutter> [--no-service] [--no-flutter]` repeats the consumers on
other hosts.

`python3 tools/native_payload.py --config tools/payload.json --mode candidate --output <fresh dir>`
is a second, narrower check of the same archives, run by
`.gitea/workflows/payload.yml` on every push to main and `maintenance/**`. It
extracts both archives, makes the extraction read-only and hashes it, builds a
fresh Flutter app on it and loads the bundled library from a Dart program, then
fails if any build step wrote into a package directory, as a pub cache would
refuse. `--mode hosted` resolves the published `zerotier` instead of the
candidate. `tools/README.md` describes it.

The Gitea gate runs on Linux only. macOS, Windows, Android and iOS evidence
comes from runs by hand against archives built by `verify`: `consume` on
macOS and Windows (and `verify` itself on macOS), and fresh Flutter apps on the
extracted archives for Android (emulator) and iOS (simulator), which the tool
does not automate. On macOS the Flutter
consumer needs CocoaPods, and the gate raises the consumer app to macOS 12.0
because Xcode 27 rejects the 10.15 target of Flutter templates before 3.47. Pub
archives record file mtimes, so compare extracted contents rather than archive
hashes across builds.
`tools/zerotier_dart_consumer/test/zerotier_one_test.dart` is a manual probe
that backs the zerotier-one column of the package compatibility table.

Five files in manytier-crypto and manytier-node are ported from ZeroTier One
1.14.x (listed in NOTICE). ZeroTier One's Business Source License 1.1 converted
to the Apache License 2.0 on its 2026-01-01 Change Date, so those files carry
an SPDX `MIT AND Apache-2.0` header and ZeroTier, Inc. attribution, both crates
declare `MIT AND Apache-2.0` and ship LICENSE-APACHE, and the plugin's `rust/`
includes it. The rest of the project is MIT. Counsel may still want to confirm
that ManyTier's use before 2026-01-01 stayed within the BSL's Additional Use
Grant, for example that the public root and controller were not sold as a
for-profit service.

Before publishing `zerotier_flutter`, the owner must mirror the reviewed commit
to GitHub, since both pubspec repository URLs point at `packages/` there, check
that the name is still unclaimed, confirm that `zerotier` 0.0.2 resolves from
pub.dev, and publish from a clean checkout after running `stage`. `zerotier`
itself is already out; a later `zerotier` release goes first, then
`zerotier_flutter`.

## Private release rehearsal

Before any owner publication, rehearse it on the private forge from the exact
commit to be released. Nothing in the rehearsal uploads anything.

1. Push the commit to a `maintenance/**` branch or dispatch `ci.yml`, and wait for
   every job to pass, including the font notice check and the Flutter version
   assertion, and the `payload.yml` run.
2. Run `python3 tools/package_candidates.py --output <fresh dir>` for the six
   crates and `python3 tools/zerotier_dart_package.py verify --output <fresh dir>`
   for both Dart archives, from a clean tree, and keep the output.
3. Dispatch `ci.yml` (or push a private candidate tag) to build the Docker image
   and the Linux binary candidates, then run the smoke test in the workflow.
4. Run `python3 tools/check_crate_names.py` and record its output.
5. Hand the commit, checksums and recorded outputs to the owner. Public tags,
   mirroring, the GitHub release dispatch and registry uploads stay with the
   owner.

Historical operator guides and previous validation claims remain preserved on
`docs-fixes`; they are not proof of current hardware or hosted-network behavior.
The current offline replay instructions are maintained in
[the diagnostic README](../tests/upstream-dohello-replay/README.md).
