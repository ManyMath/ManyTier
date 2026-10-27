/// Control an existing ManyTier or ZeroTier-compatible service through its
/// local HTTP API.
///
/// This library does not load native code and does not install, start or
/// configure a service. It is safe to import on the web, where a browser can
/// only reach a service that allows cross-origin requests (see the README).
///
/// For an in-process protocol node, see `package:zerotier/embedded.dart`.
library;

export 'src/api/manytier_client.dart';
export 'src/api/token_discovery.dart';
