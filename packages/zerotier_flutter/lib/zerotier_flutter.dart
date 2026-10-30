/// Flutter integration for `package:zerotier`.
///
/// Depending on this plugin builds the `zerotier_ffi` native library from the
/// Rust sources it ships, through cargokit, and bundles it with your app on
/// Android, iOS, Linux, macOS and Windows, where the `zerotier` loader finds
/// it without configuration. This library re-exports the `zerotier` control
/// client, embedded-node and virtual-network APIs:
///
/// ```dart
/// import 'package:zerotier_flutter/zerotier_flutter.dart';
///
/// ZerotierFlutter.ensureInitialized();
/// final session = createNativeEmbeddedNodeSession(
///   identitySecret: generateNativeIdentitySecret(),
///   planet: loadNativeDefaultPlanet(),
/// );
/// ```
///
/// The plugin provides no TUN or VPN backend and no platform entitlements;
/// see `package:zerotier/virtual_network.dart`.
library;

import 'package:zerotier/embedded.dart';

export 'package:zerotier/embedded.dart';
export 'package:zerotier/virtual_network.dart';
export 'package:zerotier/zerotier.dart';

/// Flutter-side helpers for the bundled native library.
abstract final class ZerotierFlutter {
  /// Loads the bundled `zerotier_ffi` library so that a missing or broken
  /// build fails at startup rather than on first use.
  ///
  /// Returns false where the embedded node is unavailable (the web), true
  /// once the library has loaded. Throws `EmbeddedNodeException` if it cannot
  /// be found.
  static bool ensureInitialized() {
    if (!embeddedNodeRuntimeSupported) return false;
    loadNativeDefaultPlanet();
    return true;
  }
}
