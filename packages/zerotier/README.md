# zerotier

Dart SDK for ZeroTier V1 networking from the
[ManyTier](https://github.com/ManyMath/ManyTier) project. ManyTier is a Rust
implementation of the ZeroTier V1 protocol. It is not affiliated with or
endorsed by ZeroTier, Inc.

The package does three separate jobs. Importing it does none of them on its
own, and it never installs a service, a VPN or a network driver.

| Job | Import | Needs |
| --- | --- | --- |
| Control a service that is already running (`manytier service` or `zerotier-one`) | `package:zerotier/zerotier.dart` | The service, its auth token. No native code. |
| Run a protocol node inside your process | `package:zerotier/embedded.dart` | The `zerotier_ffi` native library: Flutter apps add `zerotier_flutter`; Dart programs build it with cargo |
| Route operating-system traffic through a virtual network | `package:zerotier/virtual_network.dart` | A TUN or VPN backend that your application provides |

`package:zerotier/native.dart` adds native-only building blocks for the
embedded node. Everything under `lib/src/` is private to the package. This
package is pure Dart and contains no native code; the companion
[`zerotier_flutter`](https://pub.dev/packages/zerotier_flutter) plugin builds
and bundles the native library for Flutter apps and re-exports this API.

```yaml
dependencies:
  zerotier: ^0.0.2
```

## Controlling a running service

`HttpManyTierClient` speaks plain HTTP to the service API, by default on
`127.0.0.1:9993` (see the `host` and `port` parameters), and sends the token
in the `X-ZT1-Auth` header. Services keep the token in `authtoken.secret` in
their data directory. The controller operations need a service with its
network controller enabled, such as `manytier service --controller-mode`.

```dart
import 'package:zerotier/zerotier.dart';

final client = HttpManyTierClient(token: await discoverAuthToken());
try {
  final status = await client.status();
  print('${status.address} online: ${status.online}');
  for (final network in await client.networks()) {
    print('${network.id} ${network.status} ${network.assignedAddresses}');
  }
} finally {
  client.close();
}
```

`discoverAuthToken()` only looks in ManyTier locations: `~/.manytier/`,
`./manytier-data/` and `/var/lib/manytier/`. It returns `null` on the web and
when no candidate file can be read or decoded, skipping any that cannot.
For `zerotier-one`, read its
`authtoken.secret` yourself, which usually requires elevated permissions.

Every method throws one of three exceptions:

- `ServiceUnreachable`: the connection failed, or there was no answer within
  `HttpManyTierClient.requestTimeout` (10 seconds).
- `Unauthorized`: the service answered 401.
- `ApiError`: any other non-2xx status, or a body that does not match the
  model. `status` holds the HTTP status code.

Malformed network, moon or node ids throw `ArgumentError` before any request
is sent. Call `close()` when you are done. It closes the `http.Client`, so if
you passed in your own client, its other users lose it too.

### Compatibility

Only the operations below have been tested. "ManyTier" means the archive
consumer gate ran them against `manytier service` from the same commit as
this package. "zerotier-one 1.16.2" means the manual probe
`tools/zerotier_dart_consumer/test/zerotier_one_test.dart` in the ManyTier
repository passed against an unprivileged official 1.16.2 instance on Linux
with its own data directory and port. That instance could not create a TAP
device. No other zerotier-one version has been tried.

| Operation | ManyTier | zerotier-one 1.16.2 |
| --- | --- | --- |
| `status` | passes | passes |
| `peers` | passes | passes |
| `networks` | passes | passes, empty list only |
| `joinNetwork` | passes | not verified: an unprivileged instance cannot create the TAP device |
| `leaveNetwork` | passes | returns without error; only tried on a network that was never joined |
| `moons` | passes | passes, empty list only |
| `orbitMoon`, `deorbitMoon` | pass with a moon file in `moons.d` | not verified |
| `controllerNetworkIds` | passes | passes |
| `createControllerNetwork`, `updateControllerNetwork`, `controllerNetwork`, `deleteControllerNetwork` | pass | pass, reading back name, private, MTU, IPv4 auto-assign, pools and routes |
| `controllerMemberIds`, `deleteControllerMember` | pass | pass |
| `controllerMember`, `updateControllerMember` | pass | fail with `ApiError`: zerotier-one names the network field `nwid`, while the model requires `networkId` |
| wrong token | `Unauthorized` | `Unauthorized` |

Model fields follow the ManyTier service. Official responses carry extra
fields, which the models ignore. Treat anything not listed above as untested.

### Browsers

`zerotier.dart` imports neither `dart:io` nor `dart:ffi`, so it compiles for
the web. Calling a service from a browser usually still fails:

- The custom `X-ZT1-Auth` header triggers a CORS preflight. Both
  `manytier service` and zerotier-one 1.16.2 answer it without
  `Access-Control-Allow-Origin` (the tests above check this), so browsers
  block the request.
- The client always uses plain `http`, which pages served over `https`
  cannot call.
- The page needs the auth token, which gives full control of the node.

Serve the page from the same origin as a proxy you control, and have the
proxy add the token on the server side.

## Running an embedded node

An embedded node runs the ZeroTier V1 protocol in your process through FFI.
It exchanges UDP datagrams with peers and reports what happens as
`EmbeddedNodeAction`s: datagrams to send, network configurations, virtual
Ethernet frames and similar events. It creates no network interface. See
[Routing operating-system traffic](#routing-operating-system-traffic).

### Getting the native library

No prebuilt binaries are distributed; the library is built from source with
Rust 1.85.1 or newer (tested with 1.94.0 and 1.98.1), the platform linker
Rust uses (a C toolchain on Linux, the Xcode command line tools on macOS, the
MSVC build tools on Windows) and access to crates.io on the first build.

In a Flutter app, depend on `zerotier_flutter` instead of building anything
yourself. Its build hooks compile the Rust sources it ships, through
cargokit, for Android, iOS, Linux, macOS and Windows, and bundle the library
where the loader below finds it.

A Dart program without Flutter builds the same sources with cargo. `dart pub
unpack --no-resolve` fetches them without adding the plugin to your app and
without resolving its Flutter dependencies:

```bash
dart pub unpack --no-resolve zerotier_flutter
cargo build --release --locked --manifest-path zerotier_flutter-0.0.2/rust/Cargo.toml
# Linux shown; use libzerotier_ffi.dylib on macOS, zerotier_ffi.dll on Windows.
export MANYTIER_FFI_LIBRARY=$PWD/zerotier_flutter-0.0.2/rust/target/release/libzerotier_ffi.so
```

The output is `libzerotier_ffi.so`, `libzerotier_ffi.dylib` or
`zerotier_ffi.dll`; ship it next to your executable or pass its path. In a
ManyTier checkout, `cargo build --release --locked -p manytier-ffi` builds
the same library from the workspace.

### Loading the library

Every native entry point accepts `libraryPath`. A non-empty path is opened
exactly as given, and a failure to open it or to find a symbol in it throws
`ArgumentError` from `dart:ffi`. An empty string looks the symbols up in the
running process, which suits a statically linked library. With no
`libraryPath`, the first of these that opens is used:

1. the `MANYTIER_FFI_LIBRARY` environment variable
2. `<executable dir>/<name>` and `<executable dir>/lib/<name>`, where Flutter
   bundles the library on Windows and Linux
3. on macOS and iOS, `zerotier_flutter.framework/zerotier_flutter`, where
   `zerotier_flutter` links the library: in the app's `Frameworks`
   directory, and outside product mode also through the dynamic linker's
   relative framework search
4. `<name>` through the system search path, which reaches the library
   `zerotier_flutter` bundles on Android; on other platforms only outside
   product (AOT release) mode
5. outside product mode only: `<name>`, `lib/<name>`,
   `target/{debug,release}/<name>` and `../../target/{debug,release}/<name>`
   relative to the current directory
6. on macOS and iOS, the process image, if it exports the library's symbols

Under `dart run`, the executable is the Dart VM, so set
`MANYTIER_FFI_LIBRARY`, pass `libraryPath`, or run from the directory that
holds the library. If none opens, `EmbeddedNodeException` lists every path it
tried. A `MANYTIER_FFI_LIBRARY` that does not open is skipped rather than
reported, so check that path when an unexpected library loads.

### Using a session

```dart
import 'package:zerotier/embedded.dart';

final session = createNativeEmbeddedNodeSession(
  identitySecret: generateNativeIdentitySecret(),
  planet: loadNativeDefaultPlanet(),
);
try {
  final now = DateTime.now().millisecondsSinceEpoch;
  for (final action in session.bootstrap(now)) {
    if (action.kind == EmbeddedNodeActionKind.sendTo) {
      // Send action.data to action.socketAddress over UDP.
    }
  }
  session.clearActions();
} finally {
  session.close();
}
```

`example/embedded_node_example.dart` is a runnable version that sends
nothing. To run a node on a real UDP socket, use
`startNativeEmbeddedNodeRuntime`:

```dart
final runtime = await startNativeEmbeddedNodeRuntime(
  EmbeddedNodeRuntimeConfig(dataDir: '/path/to/state', udpPort: 9994),
);
final subscription = runtime.actions.listen(
  (action) => print(action.kind),
  onError: (Object error) => print('datagram or node error: $error'),
);
// ...
await runtime.close();
await subscription.cancel();
```

The runtime does the following:

- It loads the identity from `identityPath`, by default
  `dataDir/identity.secret`. It must be a regular file, not a symlink, and an
  existing file is tightened to mode 0600. If there is none, it generates one
  with mode 0600 inside an owner-only staging directory and hard-links it into
  place, so that a file created concurrently is never overwritten. It then
  writes the public identity next to it (`identity.public`) with default
  permissions. On Windows the file is renamed into place, without that
  overwrite protection, and keeps the directory's inherited ACL. `dataDir`
  must be a directory that only you control.
- It uses the `planet` bytes from the config if set. Otherwise it reads
  `planetPath`, or `planet.bin` then `planet` in `dataDir` when `planetPath`
  is null. If no such file exists, it silently uses the default planet
  compiled into the library, so check that a custom `planetPath` exists.
- It binds UDP on `udpHost:udpPort`, by default `0.0.0.0:9993`. That
  conflicts with a ZeroTier or ManyTier service on the same host, so pick
  another port. `0` asks the OS for a free one.
- It sends bootstrap HELLOs and then ticks every `tickInterval`, by default
  5 seconds. `Duration.zero` disables the timer.

Use `EmbeddedNodeRuntimeStarter` with your own loader, session factory or
endpoint to replace any of these steps.

### Ownership and disposal

- `EmbeddedNodeSession`, `NativeEmbeddedNodeDriver`, `EmbeddedNodeHost` and
  `EmbeddedNodeRuntime` own native memory or sockets. Close each one exactly
  once. Further `close()` calls do nothing; any other call after closing
  throws `EmbeddedNodeException`.
- A `NativeFinalizer` frees a driver that was never closed when it is garbage
  collected. That is a safety net with no timing guarantee, so close
  explicitly.
- `EmbeddedNodeHost.close()` (and so `EmbeddedNodeRuntime.close()`) lets the
  operation in progress finish, skips queued operations that have not
  started, then closes the session and, unless `closeEndpoint` is false, the
  datagram endpoint.
- Action lists are copies. The native buffers are only valid until the next
  call, so the bindings never hand them out.
- Native calls are synchronous and run on the calling isolate. Use one
  session from one isolate at a time. `EmbeddedNodeHost` serializes its own
  work.
- Errors from individual datagram sends arrive as errors on the `actions`
  stream and do not stop the node. Listen with an `onError` handler.

## Routing operating-system traffic

`package:zerotier/virtual_network.dart` defines the boundary between the
node and the operating system: `EmbeddedVirtualNetworkFactory`,
`EmbeddedVirtualNetworkInterface`, and `EmbeddedVirtualNetworkCoordinator`,
which creates an interface when a network is configured and moves IPv4 and
IPv6 packets in both directions. It also parses the managed addresses, routes
and MTU from a network configuration.

No implementation ships in this package, and nothing in it creates a TUN
device, configures routes, asks for VPN permission or provides platform
entitlements. Those need privileged helpers, a macOS Network Extension with
signed entitlements, an Android `VpnService` or a similar platform
component, which your application has to provide.
`UnsupportedEmbeddedVirtualNetworkFactory` reports the feature as
unavailable when no backend exists. The ManyTier application connects these
interfaces to its own platform code through a Flutter method channel, which
is not part of this package.

## Platform support

| | HTTP client | Embedded node |
| --- | --- | --- |
| Linux x64 | tested against a live `manytier service` | tested: built from the archive, consumer tests pass |
| macOS arm64 | tested against a live `manytier service` | tested: built from the archive, consumer tests pass |
| Windows x64 | expected to work (pure Dart) | tested: built from the archive, consumer tests pass |
| Android, iOS | not tested | through `zerotier_flutter`, which builds and bundles the library and is tested on an Android emulator and an iOS simulator; on iOS `embeddedNodeRuntimeEntryPointSupported` is false |
| Web | compiles; see [Browsers](#browsers) | unsupported: entry points throw `EmbeddedNodeException` |

Also not supported: protocol V2, TUN or VPN backends of any kind, and
installing or managing services.

## License

MIT; see `LICENSE`. `NOTICE` covers the package identity. The native
library's sources, their notices and `rust/DEPENDENCIES.md`, which lists the
licenses of the crates compiled into it, ship in `zerotier_flutter`.
