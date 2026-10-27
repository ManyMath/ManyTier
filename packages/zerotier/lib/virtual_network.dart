/// Abstractions for connecting an embedded node to operating-system traffic.
///
/// This library contains no TUN, VPN or packet-tunnel backend. An
/// application supplies an `EmbeddedVirtualNetworkFactory` for its platform,
/// along with any entitlements, permissions or privileged helpers the
/// platform requires. Without one, `UnsupportedEmbeddedVirtualNetworkFactory`
/// reports the feature as unavailable.
library;

export 'src/embedded/embedded_virtual_network.dart';
