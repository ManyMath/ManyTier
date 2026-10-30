import 'package:flutter_test/flutter_test.dart';
import 'package:zerotier_flutter/zerotier_flutter.dart';

void main() {
  test('re-exports the zerotier control client and embedded node API', () {
    final client = HttpManyTierClient(port: 9993);
    addTearDown(client.close);
    expect(client.port, 9993);
    expect(networkIdPattern.hasMatch('8056c2e21c000001'), isTrue);
    expect(
      EmbeddedNodeActionKind.fromFfiCode(1),
      EmbeddedNodeActionKind.sendTo,
    );
    expect(
      const UnsupportedEmbeddedVirtualNetworkFactory().isSupported,
      isFalse,
    );
  });
}
