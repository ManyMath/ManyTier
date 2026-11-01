# zerotier_flutter

Flutter plugin for [`zerotier`](https://pub.dev/packages/zerotier), the Dart
SDK for ZeroTier V1 networking from the
[ManyTier](https://github.com/ManyMath/ManyTier) project. ManyTier is a Rust
implementation of the ZeroTier V1 protocol. It is not affiliated with or
endorsed by ZeroTier, Inc.

`zerotier` is pure Dart. This plugin adds the `zerotier_ffi` native library
that its embedded node needs: the archive ships the Rust sources (`rust/`)
and a vendored [cargokit](https://github.com/irondash/cargokit), and your
app's normal Flutter build compiles them for the target platform and bundles
the result. No prebuilt binaries are downloaded.

```yaml
dependencies:
  zerotier_flutter: ^0.0.2
```

```dart
import 'package:zerotier_flutter/zerotier_flutter.dart';

void main() {
  ZerotierFlutter.ensureInitialized(); // fails fast if the library is missing
  final session = createNativeEmbeddedNodeSession(
    identitySecret: generateNativeIdentitySecret(),
    planet: loadNativeDefaultPlanet(),
  );
  // ...
  session.close();
}
```

`package:zerotier_flutter/zerotier_flutter.dart` re-exports the `zerotier`
control client (`zerotier.dart`), embedded node (`embedded.dart`) and
virtual-network interfaces (`virtual_network.dart`). See the
[`zerotier` README](https://pub.dev/packages/zerotier) for the API, the HTTP
compatibility table, ownership rules and what is not supported. In
particular, neither package installs a VPN, creates a TUN device or provides
platform entitlements.

## Build requirements

Building an app with this plugin needs, on the build machine:

- Rust through rustup, 1.85.1 or newer. cargokit runs the `stable`
  toolchain and asks rustup for the target your build needs, so the first
  build of a new target (for example Android ABIs) installs it.
- The platform's usual Flutter toolchain: Xcode for iOS and macOS, the
  Android NDK for Android, Visual Studio with C++ for Windows, a C toolchain
  for Linux.
- Access to crates.io on the first build, or a populated cargo cache.

Xcode 27 builds only for macOS 12.0 and later. Apps created with Flutter
before 3.47 target macOS 10.15; raise `MACOSX_DEPLOYMENT_TARGET` in the
Runner project and the `platform :osx` line of `macos/Podfile` to 12.0, and
set the same deployment target for the pod targets in the Podfile's
`post_install` hook, or the build fails before compiling anything.

The library is built as `libzerotier_ffi.so` (Linux, bundled in `lib/`;
Android, in the APK's `jniLibs`), `zerotier_ffi.dll` (Windows, next to the
executable) and a static library force-linked into
`zerotier_flutter.framework` (iOS and macOS). The `zerotier` loader looks in
exactly those places, so no `libraryPath` or environment variable is needed.

## Platform support

| Platform | Status |
| --- | --- |
| Linux x64 | tested: a fresh app built from the published archives loads the library and runs a node |
| macOS arm64 | tested: a fresh app built from the published archives (Xcode 27.1, CocoaPods 1.17) loads the bundled library and runs a node |
| Windows x64 | tested: a fresh app built from the published archives (Visual Studio Build Tools 2026) loads the bundled `zerotier_ffi.dll` and runs a node |
| Android | release APK (arm64-v8a, armeabi-v7a, x86_64) built from the repository copy of this plugin and run on an x86_64 emulator, where it loaded the bundled library; not yet repeated from the published archive |
| iOS | builds are configured but not tested; on iOS `embeddedNodeRuntimeEntryPointSupported` is false |
| Web | no native library; `ensureInitialized()` returns false and native calls throw |

## License

MIT; see `LICENSE`. `NOTICE` covers the package identity, the bundled Rust
sources (whose own notice is `rust/NOTICE`) and the vendored cargokit.
`rust/DEPENDENCIES.md` lists the licenses of the crates linked into the
native library.
