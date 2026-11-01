import 'dart:io';
import 'dart:ffi' as ffi;

import 'package:ffi/ffi.dart';
import 'dart:typed_data';

import 'embedded_datagram_endpoint.dart';
import 'embedded_node.dart';
import 'embedded_node_factory.dart';
import 'embedded_node_runtime.dart';

// The ManyTier iOS app has no packet tunnel target, so the runtime entry point
// is reported unsupported on iOS even where zerotier_flutter links the library.
// startNativeEmbeddedNodeRuntime does not check this flag.
bool get embeddedNodeRuntimeEntryPointSupported => !Platform.isIOS;
String? get embeddedNodeRuntimeEntryPointUnsupportedReason => Platform.isIOS
    ? 'The embedded node runtime is not available on iOS.'
    : null;

typedef NativeIdentitySecretGenerator = String Function({String? libraryPath});
typedef IdentityPermissionSetter = void Function(String path, int mode);

Future<EmbeddedNodeRuntime> startNativeEmbeddedNodeRuntime(
  EmbeddedNodeRuntimeConfig config,
) {
  return EmbeddedNodeRuntimeStarter(
    loader: const IoEmbeddedNodeRuntimeLoader(),
    sessionFactory: createNativeEmbeddedNodeSession,
    endpointFactory: ({required String host, required int port}) {
      return createRawSocketEmbeddedDatagramEndpoint(host: host, port: port);
    },
    defaultPlanetLoader: (libraryPath) =>
        loadNativeDefaultPlanet(libraryPath: libraryPath),
  ).start(config);
}

class IoEmbeddedNodeRuntimeLoader implements EmbeddedNodeRuntimeLoader {
  const IoEmbeddedNodeRuntimeLoader({
    this.identitySecretGenerator = generateNativeIdentitySecret,
    this.setIdentityPermissions = _setIdentityPermissions,
  });

  final NativeIdentitySecretGenerator identitySecretGenerator;
  final IdentityPermissionSetter setIdentityPermissions;

  @override
  Future<String> loadIdentitySecret(EmbeddedNodeRuntimeConfig config) async {
    final file = File(config.resolvedIdentityPath);
    // The configured parent must be owner-controlled. Existing-file type,
    // chmod and read operations are separate path operations, not a defense
    // against replacement by an untrusted writer in a shared directory.
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.file) {
      throw FileSystemException('Identity must be a regular file', file.path);
    }
    if (type == FileSystemEntityType.notFound) {
      final value = identitySecretGenerator(
        libraryPath: config.libraryPath,
      ).trim();
      if (value.isEmpty) {
        throw const EmbeddedNodeException(
          'Generated embedded node identity is empty.',
        );
      }
      final publicIdentity = _publicIdentityFromSecret(value);
      await file.parent.create(recursive: true);
      // The configured parent is trusted. The temporary directory is made
      // owner-only before creating even an empty file inside it.
      final staging = await file.parent.createTemp('.manytier-identity-');
      try {
        setIdentityPermissions(staging.path, 0x1c0); //0700
        final prepared = File('${staging.path}/identity.secret');
        await prepared.create(exclusive: true);
        setIdentityPermissions(
          prepared.path,
          0x180,
        ); //0600, before secret bytes
        await prepared.writeAsString('$value\n', flush: true);
        _installNewIdentity(prepared, file);
      } finally {
        await staging.delete(recursive: true);
      }
      await File(
        _publicIdentityPath(file.path),
      ).writeAsString('$publicIdentity\n', flush: true);
      return value;
    }
    // Tighten legacy files before reading; this cannot revoke already-open
    // readers or undo any prior exposure of an existing identity.
    setIdentityPermissions(file.path, 0x180);
    final value = (await file.readAsString()).trim();
    if (value.isEmpty) {
      throw EmbeddedNodeException(
        'Embedded node identity at ${file.path} is empty.',
      );
    }
    return value;
  }

  @override
  Future<Uint8List?> loadPlanet(EmbeddedNodeRuntimeConfig config) async {
    for (final path in config.planetCandidatePaths) {
      final file = File(path);
      if (await file.exists()) {
        return file.readAsBytes();
      }
    }
    return null;
  }
}

String _publicIdentityPath(String identityPath) {
  const suffix = '.secret';
  if (identityPath.endsWith(suffix)) {
    return '${identityPath.substring(0, identityPath.length - suffix.length)}.public';
  }
  return '$identityPath.public';
}

String _publicIdentityFromSecret(String secret) {
  final parts = secret.trim().split(':');
  if (parts.length < 3) {
    throw const EmbeddedNodeException(
      'Generated embedded node identity is not in identity.secret format.',
    );
  }
  return parts.take(3).join(':');
}

// Windows retains its inherited ACL behavior; POSIX permission guarantees
// below apply to Linux/macOS. Never shell out or expose secret contents in argv.
void _setIdentityPermissions(String path, int mode) {
  if (Platform.isWindows) return;
  final nativePath = path.toNativeUtf8();
  try {
    final library = ffi.DynamicLibrary.process();
    // Darwin mode_t is uint16_t; Linux mode_t is uint32_t.
    final chmod = (Platform.isMacOS || Platform.isIOS)
        ? library.lookupFunction<
            ffi.Int32 Function(ffi.Pointer<Utf8>, ffi.Uint16),
            int Function(ffi.Pointer<Utf8>, int)
          >('chmod')
        : library.lookupFunction<
            ffi.Int32 Function(ffi.Pointer<Utf8>, ffi.Uint32),
            int Function(ffi.Pointer<Utf8>, int)
          >('chmod');
    if (chmod(nativePath, mode) != 0) {
      throw FileSystemException('Cannot restrict identity permissions', path);
    }
  } finally {
    calloc.free(nativePath);
  }
}

void _installNewIdentity(File prepared, File destination) {
  if (Platform.isWindows) {
    prepared.renameSync(destination.path);
    return;
  }
  final source = prepared.path.toNativeUtf8();
  final target = destination.path.toNativeUtf8();
  try {
    final link = ffi.DynamicLibrary.process()
        .lookupFunction<
          ffi.Int32 Function(ffi.Pointer<Utf8>, ffi.Pointer<Utf8>),
          int Function(ffi.Pointer<Utf8>, ffi.Pointer<Utf8>)
        >('link');
    // Same-filesystem link installs the fully written 0600 inode atomically,
    // and fails rather than overwriting an identity created concurrently.
    if (link(source, target) != 0) {
      throw FileSystemException(
        'Cannot install new identity without replacing an existing file',
        destination.path,
      );
    }
  } finally {
    calloc.free(source);
    calloc.free(target);
  }
}
