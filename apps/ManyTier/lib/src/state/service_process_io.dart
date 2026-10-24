/// Native process starter for `manytier service`.
library;

import 'dart:async';
import 'dart:io';

import 'service_process.dart';

ManyTierServiceStarter createPlatformServiceStarter() {
  return IoManyTierServiceStarter();
}

class IoManyTierServiceStarter implements ManyTierServiceStarter {
  IoManyTierServiceStarter({Map<String, String>? environment})
    : _environment = environment ?? Platform.environment;

  final Map<String, String> _environment;

  @override
  bool get isSupported => true;

  @override
  String? get unsupportedReason => null;

  @override
  String get defaultDataDir {
    final String? home = _environment['HOME'] ?? _environment['USERPROFILE'];
    if (home != null && home.isNotEmpty) return '$home/.manytier';
    return '${Directory.current.path}/manytier-data';
  }

  @override
  String commandPreview(ManyTierServiceStartRequest request) {
    return quoteCommand(<String>[
      _configuredExecutable ?? 'manytier',
      ...manyTierServiceArguments(request),
    ]);
  }

  @override
  Future<StartedManyTierService> start(
    ManyTierServiceStartRequest request,
  ) async {
    final String executable = await _resolveExecutable();
    await Directory(request.dataDir).create(recursive: true);
    final List<String> args = manyTierServiceArguments(request);
    final Process process = await Process.start(
      executable,
      args,
      mode: ProcessStartMode.normal,
    );
    unawaited(process.stdout.drain<void>());
    unawaited(process.stderr.drain<void>());
    return StartedManyTierService(
      pid: process.pid,
      command: ManyTierServiceCommand(
        executable: executable,
        arguments: args,
      ).commandLine,
      stop: () async {
        process.kill();
        try {
          await process.exitCode.timeout(const Duration(seconds: 2));
        } on TimeoutException {
          process.kill(ProcessSignal.sigkill);
        }
      },
    );
  }

  String? get _configuredExecutable {
    final String? value = _environment['MANYTIER_BINARY'];
    return value == null || value.trim().isEmpty ? null : value.trim();
  }

  Future<String> _resolveExecutable() async {
    final String? path = findManyTierExecutable(_environment);
    if (path != null) return path;
    throw const ServiceStartUnavailable(
      'Could not find the manytier binary. Set MANYTIER_BINARY or add it to PATH.',
    );
  }
}

/// Locates the `manytier` binary: `MANYTIER_BINARY` first, then `PATH`, then
/// the usual install directories.
///
/// An app launched from Finder or the Dock inherits launchd's minimal PATH
/// (/usr/bin:/bin:/usr/sbin:/sbin), which misses Homebrew and cargo installs.
String? findManyTierExecutable(Map<String, String> environment) {
  final String? configured = environment['MANYTIER_BINARY']?.trim();
  if (configured != null && configured.isNotEmpty) {
    return _findIn(_pathDirectories(environment), configured, environment) ??
        File(configured).absolute.path;
  }
  final String? home = environment['HOME'] ?? environment['USERPROFILE'];
  return _findIn(
    <String>[
      ..._pathDirectories(environment),
      '/opt/homebrew/bin',
      '/usr/local/bin',
      if (home != null && home.isNotEmpty) '$home/.cargo/bin',
    ],
    'manytier',
    environment,
  );
}

List<String> _pathDirectories(Map<String, String> environment) {
  final String? path = environment['PATH'];
  if (path == null || path.isEmpty) return const <String>[];
  return path
      .split(Platform.isWindows ? ';' : ':')
      .where((String dir) => dir.isNotEmpty)
      .toList();
}

String? _findIn(
  List<String> directories,
  String executable,
  Map<String, String> environment,
) {
  final List<String> extensions = Platform.isWindows
      ? (environment['PATHEXT'] ?? '.EXE;.BAT;.CMD')
            .split(';')
            .where((String extension) => extension.isNotEmpty)
            .toList()
      : <String>[''];
  for (final String dir in directories) {
    for (final String extension in extensions) {
      final File candidate = File('$dir/$executable$extension');
      if (candidate.existsSync()) return candidate.path;
    }
  }
  return null;
}
