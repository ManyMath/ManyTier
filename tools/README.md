# zerotier_flutter payload gate

`native_payload.py` builds the archives `dart pub publish` would upload for
`zerotier` and `zerotier_flutter` from a disposable copy of the checkout,
extracts them, and consumes the extractions the way a pub cache would: a fresh
Flutter app depends on the extracted `zerotier_flutter`, `flutter build linux
--debug` compiles the bundled Rust sources through cargokit, and a Dart
consumer loads exactly the bundled `libzerotier_ffi.so` and starts an embedded
node session. No package is published and no network traffic is sent to a
ZeroTier network.

    python3 -m unittest discover -s tools/tests -v
    python3 tools/native_payload.py --config tools/payload.json --mode candidate --output /tmp/zerotier-candidate

Use a new output directory for every run. Candidate mode overrides `zerotier`
with the extracted candidate after checking that its version satisfies the
range `zerotier_flutter` declares. Hosted mode (`--mode hosted`) resolves
`zerotier ^0.0.2` from pub.dev instead and needs network access to it.

`packages/zerotier_flutter/rust` is generated, not tracked. `stage_native.py`
creates it inside the disposable copy by committing that copy once with a
throwaway identity and running `tools/zerotier_dart_package.py stage`, which
reads the tracked file list from git. It refuses a checkout that already has
history and a copy that already has a `rust/` directory.

The extracted packages are made read-only (`chmod -R a-w`) and hashed before
the consumers are created, and the hash is compared after the last consumer
step, because a pub cache is not writable by a build. A build step that writes
into a package directory fails the gate: either the write is refused and the
build log shows the permission error, or, where permissions are not enforced,
the gate names the added, removed or modified paths. Permissions are restored
on every exit. `tools/payload.json` records `native_payload_sha256`, the digest
of `tools/native_payload.py` with LF line endings; the gate refuses to run when
the two differ, so a change to the script has to update the digest in the same
commit. The script is byte-identical to the one in the sound repository at its
`maintenance/20261103-payload-readonly` branch; the digest is the same.

Rust is built with the `stable` toolchain because that is what cargokit selects
when a consumer sets no toolchain; the compiler identity is in
`native-rust-version.log` in the evidence directory. The Android, iOS, macOS and
Windows platform files are checked for their cargokit contracts but only the
Linux build is run here. `tools/zerotier_dart_package.py verify` stays the
authoritative check of the archive contents and the live-service tests; this
gate adds the read-only extraction, the contract checks and the Flutter bundle
check on top of it.

The Gitea workflow `.gitea/workflows/payload.yml` runs the unit tests and the
candidate gate and the hosted gate on every push to `main` and `maintenance/**`.
