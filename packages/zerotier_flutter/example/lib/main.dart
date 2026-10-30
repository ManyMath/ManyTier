import 'package:flutter/material.dart';
import 'package:zerotier_flutter/zerotier_flutter.dart';

void main() {
  runApp(const ZerotierExampleApp());
}

/// Creates an embedded node with a throwaway identity from the bundled native
/// library and shows its address and bootstrap datagrams. Nothing is sent and
/// the identity is never stored or displayed.
class ZerotierExampleApp extends StatelessWidget {
  const ZerotierExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'zerotier_flutter example',
      home: Scaffold(
        appBar: AppBar(title: const Text('zerotier_flutter example')),
        body: Center(child: Text(describeNode(), key: const Key('summary'))),
      ),
    );
  }
}

String describeNode() {
  if (!ZerotierFlutter.ensureInitialized()) {
    return 'The embedded node is not available on this platform.';
  }
  final session = createNativeEmbeddedNodeSession(
    identitySecret: generateNativeIdentitySecret(),
    planet: loadNativeDefaultPlanet(),
  );
  try {
    final address = session.address
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    final hellos = session
        .bootstrap(DateTime.now().millisecondsSinceEpoch)
        .where((action) => action.kind == EmbeddedNodeActionKind.sendTo)
        .length;
    session.clearActions();
    return 'node $address would send $hellos bootstrap datagrams';
  } finally {
    session.close();
  }
}
