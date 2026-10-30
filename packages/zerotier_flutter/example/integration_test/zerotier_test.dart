import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:zerotier_flutter/zerotier_flutter.dart';
import 'package:zerotier_flutter_example/main.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('loads the bundled library and drives a node', (tester) async {
    // No libraryPath or MANYTIER_FFI_LIBRARY: the plugin's build must have
    // put the library where the loader looks.
    expect(ZerotierFlutter.ensureInitialized(), isTrue);
    final identity = generateNativeIdentitySecret();
    final session = createNativeEmbeddedNodeSession(
      identitySecret: identity,
      planet: loadNativeDefaultPlanet(),
    );
    try {
      final address = session.address
          .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
          .join();
      expect(address, identity.split(':').first);
      expect(
        session
            .bootstrap(1000)
            .where((action) => action.kind == EmbeddedNodeActionKind.sendTo),
        isNotEmpty,
      );
    } finally {
      session.close();
    }

    await tester.pumpWidget(const ZerotierExampleApp());
    expect(find.textContaining('would send'), findsOneWidget);
  });
}
