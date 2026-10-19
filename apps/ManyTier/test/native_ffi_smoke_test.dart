import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:manytier_app/src/embedded/embedded_node.dart';
import 'package:manytier_app/src/embedded/embedded_node_native.dart';

// Public, deterministic test identity shared with the Rust FFI tests.
const _identity =
    'faa900da4a:0:fd0c3dc3ff88ff7cbac1df44f638aa22e69a13d4f9cc90f9fb15c882c4f13e732af074384f2b44a3fc211ea490259bcf1d6cd3b6aefc19a92accef90f73ca9ce:254ad73a7b1478e7283e6ab40a81b017dd2c7296b53a6f5348b30a33f890bef1e015930d2b36979bb57bd0f83ccb01c21dfdadc446d641c49a0f9c478905082a';

void main() {
  final library = Platform.environment['MANYTIER_FFI_LIBRARY'];
  group(
    'native FFI consumer',
    () {
      test(
        'loads the planet and owns a node through bootstrap and disposal',
        () {
          final planet = loadNativeDefaultPlanet(libraryPath: library);
          expect(planet, isNotEmpty);
          final driver = NativeEmbeddedNodeDriver(
            identitySecret: _identity,
            planet: planet,
            libraryPath: library,
          );
          try {
            expect(driver.address(), [0xfa, 0xa9, 0, 0xda, 0x4a]);
            expect(driver.bootstrap(1000), greaterThan(0));
            expect(driver.actionAt(0).data, isNotEmpty);
            driver.clearActions();
            expect(driver.actionCount(), 0);
          } finally {
            driver.close();
          }
          driver.close();
          expect(driver.address, throwsA(isA<EmbeddedNodeException>()));
        },
      );
      test('failed construction reports an error without an owned handle', () {
        expect(
          () => NativeEmbeddedNodeDriver(
            identitySecret: 'invalid identity',
            planet: loadNativeDefaultPlanet(libraryPath: library),
            libraryPath: library,
          ),
          throwsA(isA<EmbeddedNodeException>()),
        );
      });
    },
    skip: library == null
        ? 'Set MANYTIER_FFI_LIBRARY to the built native library.'
        : false,
  );
}
