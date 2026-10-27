/// Native-only building blocks for the embedded node.
///
/// Importing this library requires `dart:ffi` and `dart:io`, so it cannot be
/// used on the web. Most applications only need
/// `package:zerotier/embedded.dart`; use this library to drive the native
/// library directly or to compose a custom runtime.
library;

export 'src/embedded/embedded_datagram_endpoint_io.dart'
    show RawSocketEmbeddedDatagramEndpoint;
export 'src/embedded/embedded_node_native.dart' show NativeEmbeddedNodeDriver;
export 'src/embedded/embedded_node_runtime_io.dart'
    show
        IdentityPermissionSetter,
        IoEmbeddedNodeRuntimeLoader,
        NativeIdentitySecretGenerator;
