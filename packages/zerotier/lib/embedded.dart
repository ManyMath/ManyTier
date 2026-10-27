/// Run a ZeroTier V1 protocol node inside the current process.
///
/// The node itself lives in the `zerotier_ffi` native library, which must be
/// built from the sources in this package's `native/` directory (see the
/// README). Nothing is loaded until a native function is first called.
///
/// An embedded node exchanges UDP datagrams and reports network
/// configurations and virtual Ethernet frames as `EmbeddedNodeAction`s. It
/// does not create a TUN device or route operating-system traffic; see
/// `package:zerotier/virtual_network.dart` for that boundary.
///
/// On the web every native entry point throws `EmbeddedNodeException` and
/// the `*Supported` constants are false.
library;

export 'src/embedded/embedded_datagram_endpoint.dart'
    show
        createRawSocketEmbeddedDatagramEndpoint,
        embeddedDatagramEndpointSupported,
        embeddedDatagramEndpointUnsupportedReason;
export 'src/embedded/embedded_node.dart';
export 'src/embedded/embedded_node_factory.dart'
    show
        createNativeEmbeddedNodeSession,
        embeddedNodeRuntimeSupported,
        embeddedNodeRuntimeUnsupportedReason,
        generateNativeIdentitySecret,
        loadNativeDefaultPlanet;
export 'src/embedded/embedded_node_host.dart';
export 'src/embedded/embedded_node_runtime.dart';
export 'src/embedded/embedded_node_runtime_factory.dart'
    show
        embeddedNodeRuntimeEntryPointSupported,
        embeddedNodeRuntimeEntryPointUnsupportedReason,
        startNativeEmbeddedNodeRuntime;
