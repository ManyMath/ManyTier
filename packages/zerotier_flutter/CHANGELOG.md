## 0.0.2

- First release. Builds the `zerotier_ffi` native library from the bundled
  Rust sources (`rust/`) with cargokit for Android, iOS, Linux, macOS and
  Windows, bundles it where `package:zerotier` finds it, and re-exports the
  `zerotier` API with `ZerotierFlutter.ensureInitialized()`.
- No precompiled binaries: every build compiles the Rust sources.
- The bundled Rust sources are MIT, except files ported from ZeroTier One,
  which are under the Apache License 2.0 and listed in `rust/NOTICE`.
