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
before 3.47 target macOS 10.15, and so do the pods, so the build fails before
compiling anything. Raise `MACOSX_DEPLOYMENT_TARGET` to 12.0 in the Runner
project, set `platform :osx, '12.0'` in `macos/Podfile`, and add this line to
the Podfile's `post_install` loop:

```ruby
post_install do |installer|
  installer.pods_project.targets.each do |target|
    flutter_additional_macos_build_settings(target)
    target.build_configurations.each { |config| config.build_settings['MACOSX_DEPLOYMENT_TARGET'] = '12.0' }
  end
end
```

Flutter 3.47 and later already target 12.0.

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
| Android | tested: a fresh app built from the published archives runs the integration test on an x86_64 emulator, and its release APK (arm64-v8a, armeabi-v7a, x86_64) loads the bundled library |
| iOS | tested: a fresh app built from the published archives (Xcode 27.0) runs the integration test on an iPhone simulator, and an unsigned device build links the library into the framework; `embeddedNodeRuntimeEntryPointSupported` is false on iOS |
| Web | no native library; `ensureInitialized()` returns false and native calls throw |

## License

MIT; see `LICENSE`. Portions of the bundled Rust sources are ported from
ZeroTier One and are under the Apache License 2.0 (`rust/LICENSE-APACHE`);
`rust/NOTICE` names those files. `NOTICE` covers the package identity, the
bundled Rust sources and the vendored cargokit.
`rust/DEPENDENCIES.md` lists the licenses of the crates linked into the
native library.
