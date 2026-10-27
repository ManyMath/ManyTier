import 'package:zerotier/embedded.dart';
import 'package:zerotier/virtual_network.dart';
import 'package:zerotier/zerotier.dart';

void main() {
  final client = HttpManyTierClient(port: 9993);
  client.close();
  print(embeddedNodeRuntimeSupported);
  print(embeddedDatagramEndpointUnsupportedReason);
  print(const UnsupportedEmbeddedVirtualNetworkFactory().isSupported);
}
