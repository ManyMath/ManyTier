import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zerotier/embedded.dart';
import 'package:zerotier/native.dart';

void main() {
  final library = Platform.environment['MANYTIER_FFI_LIBRARY'];

  group('native library built from the archive', () {
    test('generates an identity and drives a node session', () {
      final identity = generateNativeIdentitySecret(libraryPath: library);
      final parts = identity.split(':');
      expect(parts, hasLength(4));
      final planet = loadNativeDefaultPlanet(libraryPath: library);
      expect(planet, isNotEmpty);

      final session = createNativeEmbeddedNodeSession(
        identitySecret: identity,
        planet: planet,
        libraryPath: library,
      );
      try {
        final address = session.address
            .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
            .join();
        expect(address, parts.first);
        final hellos = session
            .bootstrap(1000)
            .where((action) => action.kind == EmbeddedNodeActionKind.sendTo)
            .toList();
        expect(hellos, isNotEmpty);
        expect(hellos.every((action) => action.data.length > 27), isTrue);
        session.clearActions();
        expect(session.pendingActions, isEmpty);
      } finally {
        session.close();
      }
      expect(() => session.address, throwsA(isA<EmbeddedNodeException>()));
    });

    test('rejects an invalid identity', () {
      final planet = loadNativeDefaultPlanet(libraryPath: library);
      expect(
        () => NativeEmbeddedNodeDriver(
          identitySecret: 'invalid identity',
          planet: planet,
          libraryPath: library,
        ),
        throwsA(isA<EmbeddedNodeException>()),
      );
    });

    test('runtime persists a private identity and reuses it', () async {
      final dataDir = await Directory.systemTemp.createTemp('zerotier-');
      addTearDown(() => dataDir.delete(recursive: true));
      final config = EmbeddedNodeRuntimeConfig(
        dataDir: dataDir.path,
        udpHost: '127.0.0.1',
        udpPort: 0,
        libraryPath: library,
        tickInterval: Duration.zero,
      );

      Future<Uint8List> runOnce() async {
        final runtime = await startNativeEmbeddedNodeRuntime(config);
        // Root HELLOs cannot leave a loopback socket; ignore send errors.
        final errors = runtime.actions.listen(null, onError: (_) {});
        try {
          await runtime.host.idle;
          return runtime.address;
        } finally {
          await runtime.close();
          await errors.cancel();
        }
      }

      final first = await runOnce();
      final secret = File('${dataDir.path}/identity.secret');
      expect(secret.existsSync(), isTrue);
      if (!Platform.isWindows) {
        expect(secret.statSync().mode & 0x1ff, 0x180);
      }
      final public = File('${dataDir.path}/identity.public').readAsStringSync();
      expect(secret.readAsStringSync(), startsWith(public.trim()));
      expect(await runOnce(), first);
    });
  }, skip: embeddedNodeRuntimeSupported ? false : 'native platforms only');
}
