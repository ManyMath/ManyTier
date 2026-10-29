## 0.0.2

- First functional release, extracted from the ManyTier application.
- `package:zerotier/zerotier.dart`: typed client for the local service HTTP
  API (status, peers, networks, moons, controller networks and members),
  with `ServiceUnreachable`, `Unauthorized` and `ApiError` failures and
  auth-token discovery for ManyTier data directories.
- `package:zerotier/embedded.dart`: in-process ZeroTier V1 node over FFI
  (`EmbeddedNodeSession`, `EmbeddedNodeHost`, a runtime starter with identity
  persistence, and a UDP endpoint).
- `package:zerotier/virtual_network.dart`: interfaces for an application's
  own TUN or VPN backend. No backend is included.
- `package:zerotier/native.dart`: native-only driver and runtime pieces.
- Rust sources for the `zerotier_ffi` native library in `native/`, built
  with `dart run zerotier:build_native`.
- The repository is now the ManyTier monorepo.
- Known incompatibility: `controllerMember` and `updateControllerMember` raise
  `ApiError` against zerotier-one, which names the network field `nwid`. See
  the compatibility table in the README.

## 0.0.1-dev.1

- Placeholder release without functionality.
