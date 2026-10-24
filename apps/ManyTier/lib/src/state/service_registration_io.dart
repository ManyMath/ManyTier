/// macOS LaunchAgent registration for `manytier service`.
library;

import 'dart:io';

import 'service_process.dart';
import 'service_process_io.dart';
import 'service_registration.dart';

typedef ProcessRunner =
    Future<ProcessResult> Function(String executable, List<String> arguments);

ManyTierServiceRegistrar createPlatformServiceRegistrar() {
  return LaunchdManyTierServiceRegistrar();
}

class LaunchdManyTierServiceRegistrar implements ManyTierServiceRegistrar {
  LaunchdManyTierServiceRegistrar({
    Map<String, String>? environment,
    ProcessRunner? processRunner,
    bool? isMacOS,
    Future<void> Function(Duration delay)? sleep,
  }) : _environment = environment ?? Platform.environment,
       _runProcess = processRunner ?? Process.run,
       _isMacOS = isMacOS ?? Platform.isMacOS,
       _sleep = sleep ?? Future<void>.delayed;

  static const String _label = 'com.manymath.manytier.service';
  static const int _bootstrapAttempts = 5;
  static const Duration _bootstrapRetryDelay = Duration(milliseconds: 400);

  final Map<String, String> _environment;
  final ProcessRunner _runProcess;
  final bool _isMacOS;
  final Future<void> Function(Duration delay) _sleep;

  @override
  bool get isSupported => _isMacOS && _home != null;

  @override
  String? get unsupportedReason {
    if (!_isMacOS) {
      return 'Persistent service registration is only available on macOS.';
    }
    if (_home == null) {
      return 'Persistent service registration needs a HOME directory.';
    }
    return null;
  }

  @override
  String get defaultDataDir {
    final String? home = _home;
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
  Future<ServiceRegistrationSnapshot> inspect(
    ManyTierServiceStartRequest request,
  ) async {
    _throwIfUnsupported();
    final String plist = _plistPath;
    final bool installed = await File(plist).exists();
    return ServiceRegistrationSnapshot(
      installed: installed,
      loaded: installed && await _isLoaded(),
      label: _label,
      plistPath: plist,
      command: installed ? await _installedCommand(plist) : null,
    );
  }

  @override
  Future<ServiceRegistrationSnapshot> install(
    ManyTierServiceStartRequest request,
  ) async {
    _throwIfUnsupported();
    final ManyTierServiceCommand command = await _commandFor(request);
    await Directory(request.dataDir).create(recursive: true);
    await Directory(_launchAgentsDir).create(recursive: true);
    await Directory(_logsDir).create(recursive: true);
    await File(_plistPath).writeAsString(_plistFor(command));

    final String domain = await _launchdDomain();
    await _runLaunchctl(<String>[
      'bootout',
      domain,
      _plistPath,
    ], ignoreFailure: true);
    await _bootstrap(domain);

    return inspect(request);
  }

  @override
  Future<ServiceRegistrationSnapshot> uninstall() async {
    _throwIfUnsupported();
    final String domain = await _launchdDomain();
    await _runLaunchctl(<String>[
      'bootout',
      domain,
      _plistPath,
    ], ignoreFailure: true);
    final File plist = File(_plistPath);
    if (await plist.exists()) {
      await plist.delete();
    }
    return ServiceRegistrationSnapshot(
      installed: false,
      loaded: false,
      label: _label,
      plistPath: _plistPath,
    );
  }

  String? get _home {
    final String? home = _environment['HOME'];
    return home == null || home.trim().isEmpty ? null : home.trim();
  }

  String get _launchAgentsDir => '${_home!}/Library/LaunchAgents';

  String get _logsDir => '${_home!}/Library/Logs/ManyTier';

  String get _plistPath => '$_launchAgentsDir/$_label.plist';

  String? get _configuredExecutable {
    final String? value = _environment['MANYTIER_BINARY'];
    return value == null || value.trim().isEmpty ? null : value.trim();
  }

  Future<ManyTierServiceCommand> _commandFor(
    ManyTierServiceStartRequest request,
  ) async {
    return ManyTierServiceCommand(
      executable: await _resolveExecutable(),
      arguments: manyTierServiceArguments(request),
    );
  }

  Future<String> _resolveExecutable() async {
    final String? path = findManyTierExecutable(_environment);
    if (path != null) return path;
    throw const ServiceRegistrationUnavailable(
      'Could not find the manytier binary. Set MANYTIER_BINARY or add it to PATH before installing the service.',
    );
  }

  /// The command the installed agent runs, read back from its plist so an
  /// existing agent can be shown and removed without resolving the binary.
  Future<String?> _installedCommand(String plistPath) async {
    final String contents;
    try {
      contents = await File(plistPath).readAsString();
    } on FileSystemException {
      return null;
    }
    final RegExpMatch? arguments = RegExp(
      r'<key>ProgramArguments</key>\s*<array>(.*?)</array>',
      dotAll: true,
    ).firstMatch(contents);
    if (arguments == null) return null;
    final List<String> parts = RegExp(r'<string>(.*?)</string>', dotAll: true)
        .allMatches(arguments.group(1)!)
        .map((RegExpMatch match) => _unescapeXml(match.group(1)!))
        .toList();
    return parts.isEmpty ? null : quoteCommand(parts);
  }

  Future<bool> _isLoaded() async {
    final String domain = await _launchdDomain();
    final ProcessResult result = await _runProcess('launchctl', <String>[
      'print',
      '$domain/$_label',
    ]);
    return result.exitCode == 0;
  }

  Future<String> _launchdDomain() async {
    final String? uid = _environment['UID'];
    if (uid != null && uid.trim().isNotEmpty) return 'gui/${uid.trim()}';
    final ProcessResult result = await _runProcess('id', const <String>['-u']);
    if (result.exitCode == 0) {
      return 'gui/${'${result.stdout}'.trim()}';
    }
    throw ServiceRegistrationUnavailable(
      'Could not determine the current user id for launchctl.',
    );
  }

  /// bootout of a running agent can return before the old instance has
  /// exited, and bootstrap then fails with "5: Input/output error" until it
  /// has, so retry that error briefly.
  Future<void> _bootstrap(String domain) async {
    final List<String> arguments = <String>['bootstrap', domain, _plistPath];
    ProcessResult result = await _runProcess('launchctl', arguments);
    for (
      int attempt = 1;
      attempt < _bootstrapAttempts && _isIoError(result);
      attempt++
    ) {
      await _sleep(_bootstrapRetryDelay);
      result = await _runProcess('launchctl', arguments);
    }
    _checkLaunchctl(result, arguments);
  }

  bool _isIoError(ProcessResult result) {
    return result.exitCode == 5 ||
        (result.exitCode != 0 &&
            '${result.stderr}'.contains('Input/output error'));
  }

  Future<void> _runLaunchctl(
    List<String> arguments, {
    bool ignoreFailure = false,
  }) async {
    final ProcessResult result = await _runProcess('launchctl', arguments);
    if (ignoreFailure) return;
    _checkLaunchctl(result, arguments);
  }

  void _checkLaunchctl(ProcessResult result, List<String> arguments) {
    if (result.exitCode == 0) return;
    final String details = <String>[
      '${result.stderr}'.trim(),
      '${result.stdout}'.trim(),
    ].where((String value) => value.isNotEmpty).join('\n');
    throw ServiceRegistrationUnavailable(
      details.isEmpty ? 'launchctl ${arguments.join(' ')} failed.' : details,
    );
  }

  String _plistFor(ManyTierServiceCommand command) {
    return '''
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$_label</string>
  <key>ProgramArguments</key>
  <array>
${command.parts.map((String part) => '    <string>${_escapeXml(part)}</string>').join('\n')}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${_escapeXml('$_logsDir/service.out.log')}</string>
  <key>StandardErrorPath</key>
  <string>${_escapeXml('$_logsDir/service.err.log')}</string>
</dict>
</plist>
''';
  }

  String _escapeXml(String value) {
    return value
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&apos;');
  }

  String _unescapeXml(String value) {
    return value
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&apos;', "'")
        .replaceAll('&amp;', '&');
  }

  void _throwIfUnsupported() {
    final String? reason = unsupportedReason;
    if (reason != null) throw ServiceRegistrationUnavailable(reason);
  }
}
