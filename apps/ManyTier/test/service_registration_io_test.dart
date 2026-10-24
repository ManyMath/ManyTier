import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:manytier_app/src/state/service_process.dart';
import 'package:manytier_app/src/state/service_process_io.dart';
import 'package:manytier_app/src/state/service_registration.dart';
import 'package:manytier_app/src/state/service_registration_io.dart';

void main() {
  test(
    'Launchd registrar writes and removes a user LaunchAgent plist',
    () async {
      final temp = await Directory.systemTemp.createTemp(
        'manytier-launchd-test-',
      );
      addTearDown(() async {
        if (await temp.exists()) {
          await temp.delete(recursive: true);
        }
      });

      final binDir = Directory('${temp.path}/bin');
      await binDir.create();
      final binary = File('${binDir.path}/manytier');
      await binary.writeAsString('#!/bin/sh\n');

      final launchctlCalls = <List<String>>[];
      final registrar = LaunchdManyTierServiceRegistrar(
        environment: <String, String>{
          'HOME': temp.path,
          'PATH': binDir.path,
          'UID': '501',
        },
        processRunner: (String executable, List<String> arguments) async {
          if (executable == 'launchctl') {
            launchctlCalls.add(<String>[executable, ...arguments]);
          }
          return ProcessResult(1, 0, '', '');
        },
        isMacOS: true,
      );

      final snapshot = await registrar.install(
        ManyTierServiceStartRequest(
          apiPort: 4242,
          udpPort: 9993,
          dataDir: '${temp.path}/many & tier',
        ),
      );

      final plist = File(snapshot.plistPath);
      expect(await plist.exists(), isTrue);
      final contents = await plist.readAsString();
      expect(contents, contains('<key>ProgramArguments</key>'));
      expect(contents, contains('<string>${binary.path}</string>'));
      expect(contents, contains('<string>--api-port</string>'));
      expect(contents, contains('<string>4242</string>'));
      expect(contents, contains('many &amp; tier'));
      expect(snapshot.installed, isTrue);
      expect(snapshot.loaded, isTrue);
      expect(snapshot.command, contains('--api-port 4242'));
      expect(launchctlCalls, hasLength(3));
      expect(launchctlCalls[0], <String>[
        'launchctl',
        'bootout',
        'gui/501',
        '${temp.path}/Library/LaunchAgents/com.manymath.manytier.service.plist',
      ]);
      expect(launchctlCalls[1], <String>[
        'launchctl',
        'bootstrap',
        'gui/501',
        '${temp.path}/Library/LaunchAgents/com.manymath.manytier.service.plist',
      ]);
      expect(launchctlCalls[2], <String>[
        'launchctl',
        'print',
        'gui/501/com.manymath.manytier.service',
      ]);

      final removed = await registrar.uninstall();

      expect(removed.installed, isFalse);
      expect(await plist.exists(), isFalse);
      expect(launchctlCalls.last, <String>[
        'launchctl',
        'bootout',
        'gui/501',
        '${temp.path}/Library/LaunchAgents/com.manymath.manytier.service.plist',
      ]);
    },
  );

  test(
    'an installed agent can be inspected and removed without the binary on PATH',
    () async {
      final temp = await Directory.systemTemp.createTemp(
        'manytier-launchd-test-',
      );
      addTearDown(() => temp.delete(recursive: true));
      final binary = File('${temp.path}/bin/manytier');
      await binary.create(recursive: true);
      final request = ManyTierServiceStartRequest(
        apiPort: 4242,
        udpPort: 9993,
        dataDir: '${temp.path}/many tier',
      );
      Future<ProcessResult> runner(String executable, List<String> args) async {
        return ProcessResult(1, 0, '', '');
      }

      final installed = await LaunchdManyTierServiceRegistrar(
        environment: <String, String>{
          'HOME': temp.path,
          'PATH': binary.parent.path,
          'UID': '501',
        },
        processRunner: runner,
        isMacOS: true,
      ).install(request);

      // Finder-launched apps see launchd's minimal PATH.
      final registrar = LaunchdManyTierServiceRegistrar(
        environment: <String, String>{
          'HOME': temp.path,
          'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
          'UID': '501',
        },
        processRunner: runner,
        isMacOS: true,
      );
      final snapshot = await registrar.inspect(request);

      expect(snapshot.installed, isTrue);
      expect(snapshot.command, installed.command);
      expect(
        snapshot.command,
        '${binary.path} service --data-dir "${temp.path}/many tier" '
        '--api-port 4242 --udp-port 9993',
      );

      final removed = await registrar.uninstall();
      expect(removed.installed, isFalse);
      expect(await File(snapshot.plistPath).exists(), isFalse);
    },
  );

  group('bootstrap after bootout', () {
    late Directory temp;
    late List<List<String>> launchctlCalls;
    late List<Duration> sleeps;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('manytier-launchd-test-');
      await File('${temp.path}/bin/manytier').create(recursive: true);
      launchctlCalls = <List<String>>[];
      sleeps = <Duration>[];
    });

    tearDown(() => temp.delete(recursive: true));

    LaunchdManyTierServiceRegistrar registrar(
      List<ProcessResult> bootstrapResults,
    ) {
      return LaunchdManyTierServiceRegistrar(
        environment: <String, String>{
          'HOME': temp.path,
          'PATH': '${temp.path}/bin',
          'UID': '501',
        },
        processRunner: (String executable, List<String> arguments) async {
          launchctlCalls.add(arguments);
          if (arguments.first == 'bootstrap' && bootstrapResults.isNotEmpty) {
            return bootstrapResults.removeAt(0);
          }
          return ProcessResult(1, 0, '', '');
        },
        isMacOS: true,
        sleep: (Duration delay) async => sleeps.add(delay),
      );
    }

    ManyTierServiceStartRequest request() => ManyTierServiceStartRequest(
      apiPort: 9993,
      udpPort: 9993,
      dataDir: '${temp.path}/data',
    );

    ProcessResult ioError() =>
        ProcessResult(1, 5, '', 'Bootstrap failed: 5: Input/output error\n');

    int bootstraps() =>
        launchctlCalls.where((List<String> c) => c.first == 'bootstrap').length;

    test('retries while the old agent is still exiting', () async {
      final snapshot = await registrar(<ProcessResult>[
        ioError(),
        ioError(),
      ]).install(request());

      expect(snapshot.installed, isTrue);
      expect(bootstraps(), 3);
      expect(sleeps, hasLength(2));
    });

    test('gives up after a bounded number of attempts', () async {
      await expectLater(
        registrar(
          List<ProcessResult>.generate(10, (_) => ioError()),
        ).install(request()),
        throwsA(
          isA<ServiceRegistrationUnavailable>().having(
            (ServiceRegistrationUnavailable e) => e.message,
            'message',
            contains('Input/output error'),
          ),
        ),
      );
      expect(bootstraps(), 5);
    });

    test('does not retry other bootstrap failures', () async {
      await expectLater(
        registrar(<ProcessResult>[
          ProcessResult(
            1,
            1,
            '',
            'Bootstrap failed: 1: Operation not permitted',
          ),
        ]).install(request()),
        throwsA(isA<ServiceRegistrationUnavailable>()),
      );
      expect(bootstraps(), 1);
      expect(sleeps, isEmpty);
    });
  });

  group('findManyTierExecutable', () {
    late Directory temp;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('manytier-resolve-test-');
    });

    tearDown(() => temp.delete(recursive: true));

    test('prefers PATH', () async {
      final onPath = File('${temp.path}/bin/manytier');
      await onPath.create(recursive: true);
      await File('${temp.path}/.cargo/bin/manytier').create(recursive: true);

      expect(
        findManyTierExecutable(<String, String>{
          'HOME': temp.path,
          'PATH': onPath.parent.path,
        }),
        onPath.path,
      );
    });

    test(
      'falls back to the cargo install dir when PATH is minimal',
      () async {
        final cargo = File('${temp.path}/.cargo/bin/manytier');
        await cargo.create(recursive: true);

        expect(
          findManyTierExecutable(<String, String>{
            'HOME': temp.path,
            'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
          }),
          cargo.path,
        );
      },
      skip:
          File('/opt/homebrew/bin/manytier').existsSync() ||
              File('/usr/local/bin/manytier').existsSync()
          ? 'a system-wide manytier install takes precedence'
          : false,
    );

    test('MANYTIER_BINARY wins over every search location', () async {
      await File('${temp.path}/.cargo/bin/manytier').create(recursive: true);

      expect(
        findManyTierExecutable(<String, String>{
          'HOME': temp.path,
          'PATH': '',
          'MANYTIER_BINARY': '/opt/manytier/manytier',
        }),
        '/opt/manytier/manytier',
      );
    });
  });
}
