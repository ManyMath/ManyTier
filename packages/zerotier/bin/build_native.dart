/// Builds the `zerotier_ffi` native library from the Rust sources shipped in
/// this package's `native/` directory.
///
///     dart run zerotier:build_native [--debug] [--target <triple>]
///         [--output <dir>] [--target-dir <dir>]
///
/// Cargo output goes under `.dart_tool/zerotier/` in the current directory,
/// never into the pub cache. The built library is copied to `--output`
/// (default: the current directory) and its absolute path is printed last.
library;

import 'dart:io';
import 'dart:isolate';

const _usage = '''
Usage: dart run zerotier:build_native [options]

Builds the zerotier_ffi native library with cargo from the Rust sources in
this package. Requires a Rust toolchain (1.85.1 or newer) and network access
to crates.io unless the dependencies are already in the cargo cache.

Options:
  --debug              Build without optimizations (default: release).
  --target <triple>    Cross-compile for a Rust target triple.
  --output <dir>       Directory that receives the library (default: .).
  --target-dir <dir>   Cargo target directory
                       (default: .dart_tool/zerotier/cargo-target).
  -h, --help           Show this help.

Values may also be given as --option=value, which allows values starting
with '-'. A build.target set in a cargo config file is not detected; use
--target or CARGO_BUILD_TARGET instead.
''';

Future<void> main(List<String> args) async {
  var release = true;
  // Cargo puts output under the triple when CARGO_BUILD_TARGET is set.
  String? target = Platform.environment['CARGO_BUILD_TARGET'];
  if (target != null && target.isEmpty) target = null;
  var output = '.';
  var targetDir = '.dart_tool/zerotier/cargo-target';
  for (var i = 0; i < args.length; i++) {
    final arg = args[i];
    final equals = arg.indexOf('=');
    final option = arg.startsWith('--') && equals > 0
        ? arg.substring(0, equals)
        : arg;
    final inline = option == arg ? null : arg.substring(equals + 1);
    String value() {
      if (inline != null) {
        if (inline.isEmpty) _fail('$option needs a value.\n\n$_usage');
        return inline;
      }
      if (i + 1 >= args.length || args[i + 1].startsWith('-')) {
        _fail(
          '$option needs a value; use $option=<value> for one '
          "starting with '-'.\n\n$_usage",
        );
      }
      return args[++i];
    }

    void flag() {
      if (inline != null) _fail('$option takes no value.\n\n$_usage');
    }

    switch (option) {
      case '--debug':
        flag();
        release = false;
      case '--target':
        target = value();
      case '--output':
        output = value();
      case '--target-dir':
        targetDir = value();
      case '-h' || '--help':
        flag();
        stdout.write(_usage);
        return;
      default:
        _fail('Unknown option $arg.\n\n$_usage');
    }
  }

  final packageRoot = await _packageRoot();
  final manifest = File('${packageRoot.path}/native/Cargo.toml');
  if (!manifest.existsSync()) {
    _fail(
      'No Rust sources at ${manifest.path}.\n'
      'Published archives include them. In a ManyTier git checkout, run\n'
      '  python3 tools/zerotier_dart_package.py stage\n'
      'from the repository root first.',
    );
  }

  final absoluteTargetDir = Directory(targetDir).absolute.path;
  final command = <String>[
    'build',
    '--manifest-path',
    manifest.path,
    '--locked',
    '-p',
    'manytier-ffi',
    '--target-dir',
    absoluteTargetDir,
    if (release) '--release',
    if (target != null) ...<String>['--target', target],
  ];
  stderr.writeln('cargo ${command.join(' ')}');
  final int status;
  try {
    final process = await Process.start(
      'cargo',
      command,
      mode: ProcessStartMode.inheritStdio,
    );
    status = await process.exitCode;
  } on ProcessException catch (error) {
    _fail(
      'Could not run cargo: ${error.message}\nInstall Rust from '
      'https://rustup.rs and make sure cargo is on PATH.',
    );
  }
  if (status != 0) _fail('cargo build failed with exit code $status.');

  final name = _libraryName(target);
  final built = File(
    [
      absoluteTargetDir,
      ?target,
      release ? 'release' : 'debug',
      name,
    ].join(Platform.pathSeparator),
  );
  if (!built.existsSync()) _fail('cargo did not produce ${built.path}.');
  final destination = Directory(output)..createSync(recursive: true);
  final copied = built.copySync(
    '${destination.absolute.path}${Platform.pathSeparator}$name',
  );
  stdout.writeln(copied.absolute.path);
}

Future<Directory> _packageRoot() async {
  final library = await Isolate.resolvePackageUri(
    Uri.parse('package:zerotier/zerotier.dart'),
  );
  if (library == null || library.scheme != 'file') {
    _fail('Cannot locate package:zerotier on disk.');
  }
  return File.fromUri(library).parent.parent;
}

String _libraryName(String? target) {
  final os = target == null
      ? Platform.operatingSystem
      : target.contains('apple')
      ? 'macos'
      : target.contains('windows')
      ? 'windows'
      : target.startsWith('wasm')
      ? 'wasm'
      : 'linux';
  return switch (os) {
    'macos' || 'ios' => 'libzerotier_ffi.dylib',
    'windows' => 'zerotier_ffi.dll',
    'wasm' => 'zerotier_ffi.wasm',
    _ => 'libzerotier_ffi.so',
  };
}

Never _fail(String message) {
  stderr.writeln(message);
  exit(1);
}
