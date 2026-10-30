// Creates an in-process node with a throwaway identity and prints the
// datagrams it would send to the default roots. Nothing is sent and nothing
// is written to disk.
//
// In a Flutter app, zerotier_flutter bundles the native library. Otherwise
// build it as the README describes and point MANYTIER_FFI_LIBRARY at it:
//
//   MANYTIER_FFI_LIBRARY=/path/to/libzerotier_ffi.so \
//     dart run example/embedded_node_example.dart
import 'package:zerotier/embedded.dart';

void main() {
  if (!embeddedNodeRuntimeSupported) {
    print(embeddedNodeRuntimeUnsupportedReason);
    return;
  }

  // The secret stays in memory; only its public address is printed.
  final identity = generateNativeIdentitySecret();
  final planet = loadNativeDefaultPlanet();
  final session = createNativeEmbeddedNodeSession(
    identitySecret: identity,
    planet: planet,
  );
  try {
    final address = session.address
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    print('node $address with a ${planet.length}-byte planet');

    final actions = session.bootstrap(DateTime.now().millisecondsSinceEpoch);
    for (final action in actions) {
      final to = action.socketAddress;
      if (action.kind == EmbeddedNodeActionKind.sendTo && to != null) {
        final host = to.family == 4
            ? to.ipv4Octets.join('.')
            : to.address
                  .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
                  .join();
        print('would send ${action.data.length} bytes to $host:${to.port}');
      } else {
        print('action ${action.kind.name}');
      }
    }
    session.clearActions();
  } finally {
    // Sessions own native memory; always close them.
    session.close();
  }
}
