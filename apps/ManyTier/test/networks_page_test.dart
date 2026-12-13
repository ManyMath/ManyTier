import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:manytier_app/src/branding.dart';
import 'package:manytier_app/src/networks/networks_page.dart';
import 'package:manytier_app/src/state/connection.dart';
import 'package:manytier_app/src/state/controller_networks.dart';
import 'package:manytier_app/src/state/embedded_runtime_lifecycle.dart';
import 'package:manytier_app/src/state/service_lifecycle.dart';
import 'package:manytier_app/src/state/service_registration.dart';
import 'package:manytier_app/src/theme.dart';
import 'package:manyui/manyui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:zerotier/virtual_network.dart';
import 'package:zerotier/zerotier.dart';

import 'fakes/fake_manytier_client.dart';
import 'fakes/fake_embedded_runtime_starter.dart';
import 'fakes/fake_embedded_virtual_network.dart';
import 'fakes/fake_service_registrar.dart';
import 'fakes/fake_service_starter.dart';

Widget _app(
  FakeManyTierClient client, {
  FakeServiceRegistrar? registrar,
  List<Override> overrides = const <Override>[],
}) {
  final serviceRegistrar = registrar ?? FakeServiceRegistrar(supported: false);
  return ProviderScope(
    overrides: <Override>[
      manyTierClientProvider.overrideWithValue(client),
      discoveredTokenProvider.overrideWith((ref) async => null),
      manyTierServiceRegistrarProvider.overrideWithValue(serviceRegistrar),
      ...overrides,
    ],
    child: const MWidgetsApp(
      debugShowCheckedModeBanner: false,
      home: NetworksPage(),
    ),
  );
}

Future<void> _settle(WidgetTester tester) async {
  for (int i = 0; i < 8; i++) {
    await tester.pump();
  }
}

Future<void> _useTallSurface(WidgetTester tester) =>
    tester.binding.setSurfaceSize(const Size(900, 2600));

Finder _textFieldWithPlaceholder(String placeholder) {
  return find.byWidgetPredicate(
    (Widget w) => w is MTextField && w.placeholder == placeholder,
  );
}

ControllerNetwork _controllerNetwork({
  String id = 'abcdef0123000001',
  String name = 'Earth',
  bool private = true,
}) {
  return ControllerNetwork(
    id: id,
    name: name,
    private: private,
    creationTime: 0,
    revision: 1,
    multicastLimit: 32,
    mtu: 2800,
    v4AssignMode: const <String, dynamic>{'zt': true},
    v6AssignMode: const <String, dynamic>{
      'zt': false,
      '6plane': false,
      'rfc4193': false,
    },
    ipAssignmentPools: const <ControllerIpPool>[
      ControllerIpPool(
        ipRangeStart: '10.147.17.1',
        ipRangeEnd: '10.147.17.254',
      ),
    ],
    enableBroadcast: true,
    routes: const <ControllerRoute>[
      ControllerRoute(target: '10.147.17.0/24', via: null),
    ],
    rules: const <Map<String, dynamic>>[],
    capabilities: const <Map<String, dynamic>>[],
    tags: const <Map<String, dynamic>>[],
  );
}

ControllerMember _controllerMember({
  String id = 'feedface01',
  String networkId = 'abcdef0123000001',
  bool authorized = false,
  List<String> ipAssignments = const <String>[],
  String name = 'Laptop',
}) {
  return ControllerMember(
    id: id,
    networkId: networkId,
    authorized: authorized,
    ipAssignments: ipAssignments,
    creationTime: 0,
    lastSeen: 0,
    name: name,
    revision: 1,
    activeBridge: false,
    noAutoAssignIps: false,
    lastAuthorizedTime: 0,
    lastDeauthorizedTime: 0,
    vMajor: -1,
    vMinor: -1,
    vRev: -1,
    vProto: -1,
    capabilities: const <int>[],
    tags: const <ControllerTag>[],
  );
}

void main() {
  group('NetworksPage service lifecycle', () {
    testWidgets('starts the local daemon from the not-running view', (
      tester,
    ) async {
      final starter = FakeServiceStarter();
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            manyTierServiceStarterProvider.overrideWithValue(starter),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      // Stated once: the page says it, the header does not repeat it.
      expect(find.text('Service not running'), findsOneWidget);
      // It says which service: the active connection's address.
      expect(
        find.textContaining('could not reach the service at 127.0.0.1:9993.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('--data-dir /tmp/manytier-test'),
        findsOneWidget,
      );

      final start = find.widgetWithText(MButton, 'Start service');
      expect(tester.widget<MButton>(start).onPressed, isNotNull);
      await tester.tap(start);
      client.statusError = null;
      await tester.pump(const Duration(milliseconds: 250));
      await _settle(tester);

      expect(starter.starts, hasLength(1));
      expect(starter.starts.single.apiPort, 9993);
      expect(find.text('Managed service'), findsOneWidget);
      expect(find.text('PID 4242'), findsOneWidget);

      final stop = find.widgetWithText(MButton, 'Stop service');
      expect(tester.widget<MButton>(stop).onPressed, isNotNull);
      await tester.tap(stop);
      await _settle(tester);

      expect(starter.stops, 1);
      expect(find.text('Managed service'), findsNothing);
    });

    testWidgets('installs and removes the login service from onboarding', (
      tester,
    ) async {
      final starter = FakeServiceStarter();
      final registrar = FakeServiceRegistrar();
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          registrar: registrar,
          overrides: <Override>[
            manyTierServiceStarterProvider.overrideWithValue(starter),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      // The Install at login button says it is not installed.
      expect(find.textContaining('not installed'), findsNothing);
      final install = find.widgetWithText(MButton, 'Install at login');
      expect(tester.widget<MButton>(install).onPressed, isNotNull);

      client.statusError = null;
      await tester.tap(install);
      await tester.pump(const Duration(milliseconds: 250));
      await _settle(tester);

      expect(registrar.installs, hasLength(1));
      expect(registrar.installs.single.apiPort, 9993);
      expect(find.text('Login service'), findsOneWidget);
      // Loaded is the normal state and gets no badge.
      expect(find.text('Loaded'), findsNothing);
      expect(find.text('Not loaded'), findsNothing);

      final remove = find.widgetWithText(MButton, 'Remove login service');
      expect(tester.widget<MButton>(remove).onPressed, isNotNull);
      await tester.tap(remove);
      await _settle(tester);

      expect(registrar.uninstalls, 1);
      expect(find.text('Login service'), findsNothing);
    });

    testWidgets('badges a login service that is installed but not loaded', (
      tester,
    ) async {
      await tester.pumpWidget(
        _app(
          FakeManyTierClient(),
          registrar: FakeServiceRegistrar(installed: true, loaded: false),
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Login service'), findsOneWidget);
      expect(find.text('Not loaded'), findsOneWidget);
      expect(find.text('Starts the service when you log in.'), findsOneWidget);
    });

    testWidgets('does not offer local process start for remote connections', (
      tester,
    ) async {
      final starter = FakeServiceStarter();
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            connectionsProvider.overrideWith(
              (ref) => const <SavedConnection>[
                SavedConnection(
                  id: 'remote',
                  label: 'Remote',
                  host: '192.0.2.10',
                ),
              ],
            ),
            activeConnectionIdProvider.overrideWith((ref) => 'remote'),
            manyTierServiceStarterProvider.overrideWithValue(starter),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      expect(
        find.textContaining('only start and stop a service on this computer'),
        findsOneWidget,
      );
      final start = find.widgetWithText(MButton, 'Start service');
      expect(tester.widget<MButton>(start).onPressed, isNull);
      expect(starter.starts, isEmpty);
    });

    testWidgets('offers nothing the platform cannot do', (tester) async {
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            manyTierServiceStarterProvider.overrideWithValue(
              FakeServiceStarter(supported: false),
            ),
            embeddedRuntimeStarterProvider.overrideWithValue(
              FakeEmbeddedRuntimeStarter(supported: false),
            ),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      // What is left is the way that works: the command and Retry.
      // Stated once: the page says it, the header does not repeat it.
      expect(find.text('Service not running'), findsOneWidget);
      expect(find.textContaining('Start it in a terminal'), findsOneWidget);
      expect(find.textContaining('manytier service'), findsOneWidget);
      expect(find.widgetWithText(MButton, 'Retry'), findsOneWidget);

      expect(find.text('Start service'), findsNothing);
      expect(find.text('Install at login'), findsNothing);
      expect(find.text('Embedded node'), findsNothing);
      expect(find.text('Start embedded node'), findsNothing);
      expect(find.textContaining('unavailable'), findsNothing);
      expect(find.textContaining('only available'), findsNothing);
    });

    testWidgets('starts and stops the embedded runtime from onboarding', (
      tester,
    ) async {
      final embeddedStarter = FakeEmbeddedRuntimeStarter();
      addTearDown(embeddedStarter.dispose);
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            embeddedRuntimeStarterProvider.overrideWithValue(embeddedStarter),
            embeddedVirtualNetworkFactoryResolverProvider.overrideWithValue(
              () async => const UnsupportedEmbeddedVirtualNetworkFactory(),
            ),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Embedded node'), findsOneWidget);
      // A missing VPN/TUN device is said in terms of what the user loses,
      // not with the platform's reason.
      expect(find.text('VPN/TUN device'), findsOneWidget);
      expect(find.text('Unavailable'), findsOneWidget);
      expect(
        find.textContaining('other apps on this device cannot use them'),
        findsOneWidget,
      );
      expect(find.textContaining('Native virtual network'), findsNothing);
      expect(find.text('The embedded node is stopped.'), findsNothing);
      final start = find.widgetWithText(MButton, 'Start embedded node');
      expect(tester.widget<MButton>(start).onPressed, isNotNull);

      await tester.ensureVisible(start);
      await tester.tap(start);
      await _settle(tester);

      expect(embeddedStarter.starts, hasLength(1));
      expect(embeddedStarter.starts.single.dataDir, '/tmp/manytier-test');
      expect(find.text('faa900da4a'), findsOneWidget);
      // A running node offers Stop only, not a Start that cannot be pressed.
      expect(find.text('Start embedded node'), findsNothing);

      final stop = find.widgetWithText(MButton, 'Stop embedded node');
      expect(tester.widget<MButton>(stop).onPressed, isNotNull);
      await tester.ensureVisible(stop);
      tester.widget<MButton>(stop).onPressed!();
      await _settle(tester);

      expect(embeddedStarter.closes, 1);
      expect(find.text('faa900da4a'), findsNothing);
      expect(find.text('Start embedded node'), findsOneWidget);
      expect(find.text('Stop embedded node'), findsNothing);
    });

    testWidgets('says nothing about VPN/TUN support when it is there', (
      tester,
    ) async {
      final embeddedStarter = FakeEmbeddedRuntimeStarter();
      addTearDown(embeddedStarter.dispose);
      final client = FakeManyTierClient(
        statusError: const ServiceUnreachable('connection refused'),
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            embeddedRuntimeStarterProvider.overrideWithValue(embeddedStarter),
            embeddedVirtualNetworkFactoryResolverProvider.overrideWithValue(
              () async => FakeEmbeddedVirtualNetworkFactory(),
            ),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Embedded node'), findsOneWidget);
      expect(find.text('VPN/TUN device'), findsNothing);
      expect(find.textContaining('Available'), findsNothing);
    });
  });

  group('NetworksPage header', () {
    testWidgets('shows the mark, the name and the connection', (tester) async {
      await tester.pumpWidget(_app(FakeManyTierClient()));
      await _settle(tester);

      expect(find.byType(ManyTierMark), findsOneWidget);
      expect(find.text('ManyTier'), findsOneWidget);
      expect(find.text('Local'), findsOneWidget);
    });
  });

  group('Connections dialog', () {
    testWidgets('forgets a connection from an icon button with a tooltip', (
      tester,
    ) async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      await tester.pumpWidget(
        _app(
          FakeManyTierClient(),
          overrides: <Override>[
            connectionsProvider.overrideWith(
              (ref) => const <SavedConnection>[
                SavedConnection(id: 'a', label: 'Local'),
                SavedConnection(id: 'b', label: 'Lab', host: '10.0.0.2'),
              ],
            ),
            activeConnectionIdProvider.overrideWith((ref) => 'a'),
          ],
        ),
      );
      await _settle(tester);

      await tester.tap(find.widgetWithText(MButton, 'Connections'));
      await _settle(tester);
      final forget = find.byWidgetPredicate(
        (Widget w) => w is MIconButton && w.label == 'Forget Lab',
      );
      expect(forget, findsOneWidget);
      expect(
        tester.widget<MIconButton>(forget).variant,
        MButtonVariant.destructiveGhost,
      );

      await tester.tap(forget);
      await _settle(tester);
      expect(find.text("Forget 'Lab'?"), findsOneWidget);
      await tester.tap(find.widgetWithText(MButton, 'Forget'));
      await _settle(tester);

      expect(find.text('10.0.0.2:9993'), findsNothing);
      expect(find.text('127.0.0.1:9993'), findsOneWidget);
    });
  });

  group('NetworksPage theme toggle', () {
    setUp(() => SharedPreferences.setMockInitialValues(<String, Object>{}));

    testWidgets('starts from the platform theme while the mode is system', (
      tester,
    ) async {
      tester.platformDispatcher.platformBrightnessTestValue = Brightness.dark;
      addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);

      await tester.pumpWidget(_app(FakeManyTierClient()));
      await _settle(tester);

      Finder icon(MIconData data) =>
          find.byWidgetPredicate((Widget w) => w is MIcon && w.icon == data);
      // The screen is dark, so the press offers the light theme, and says so.
      expect(icon(MIconData.sun), findsOneWidget);
      expect(icon(MIconData.moon), findsNothing);

      await tester.tap(find.bySemanticsLabel('Use light theme'));
      await _settle(tester);

      final container = ProviderScope.containerOf(
        tester.element(find.byType(NetworksPage)),
      );
      expect(container.read(themeModeProvider), MThemeMode.light);
      expect(icon(MIconData.moon), findsOneWidget);
      expect(find.bySemanticsLabel('Use dark theme'), findsOneWidget);
    });

    testWidgets('keeps the choice for the next start', (tester) async {
      await tester.pumpWidget(_app(FakeManyTierClient()));
      await _settle(tester);
      await tester.tap(find.bySemanticsLabel('Use dark theme'));
      await _settle(tester);

      final prefs = await SharedPreferences.getInstance();
      expect(prefs.getString('manytier.themeMode'), 'dark');

      // A new start restores it.
      final container = ProviderContainer();
      addTearDown(container.dispose);
      await container.read(themeModeLoaderProvider.future);
      expect(container.read(themeModeProvider), MThemeMode.dark);
    });

    test('follows the system when nothing is saved', () async {
      final container = ProviderContainer();
      addTearDown(container.dispose);
      await container.read(themeModeLoaderProvider.future);
      expect(container.read(themeModeProvider), MThemeMode.system);
    });
  });

  group('NetworksPage behind the console server', () {
    // The page is served from the address the connection points at, as by
    // serve_console.js, which adds the token on its side.
    final List<Override> throughServer = <Override>[
      pageOriginProvider.overrideWithValue(Uri.parse('http://127.0.0.1:9993/')),
      manyTierServiceStarterProvider.overrideWithValue(FakeServiceStarter()),
    ];

    testWidgets('says the server could not reach the service', (tester) async {
      // What serve_console.js answers when the service is down.
      final client = FakeManyTierClient(
        statusError: const ApiError(502, 'service unreachable'),
      );

      await tester.pumpWidget(_app(client, overrides: throughServer));
      await _settle(tester);

      expect(find.text('Service not reachable'), findsOneWidget);
      expect(
        find.textContaining("The console's server could not reach"),
        findsOneWidget,
      );
      expect(find.textContaining('127.0.0.1:9993'), findsNothing);
      expect(find.textContaining('--api-port'), findsNothing);
      expect(find.widgetWithText(MButton, 'Start service'), findsNothing);
      expect(find.widgetWithText(MButton, 'Retry'), findsOneWidget);
    });

    testWidgets('does not ask for a token the server would replace', (
      tester,
    ) async {
      final client = FakeManyTierClient(statusError: const Unauthorized());

      await tester.pumpWidget(_app(client, overrides: throughServer));
      await _settle(tester);

      expect(
        find.textContaining("refused the token the console's server sends"),
        findsOneWidget,
      );
      expect(find.text('Auth token'), findsNothing);
      expect(find.widgetWithText(MButton, 'Use token'), findsNothing);
    });

    testWidgets('a console talking to the service directly keeps its copy', (
      tester,
    ) async {
      final client = FakeManyTierClient(statusError: const Unauthorized());

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            pageOriginProvider.overrideWithValue(
              Uri.parse('http://127.0.0.1:8080/'),
            ),
          ],
        ),
      );
      await _settle(tester);

      expect(
        find.textContaining('The service at 127.0.0.1:9993 rejected'),
        findsOneWidget,
      );
      expect(find.text('Auth token'), findsOneWidget);
    });
  });

  group('NetworksPage errors', () {
    testWidgets('shows what the service said, not the exception', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        statusError: const ApiError(500, '{"message":"internal error"}'),
      );

      await tester.pumpWidget(_app(client));
      await _settle(tester);

      expect(find.text('Could not load this node'), findsOneWidget);
      expect(find.text('Internal error.'), findsOneWidget);
      expect(find.textContaining('ApiError'), findsNothing);
    });

    testWidgets('says controller mode is off on a node without a controller', (
      tester,
    ) async {
      final client = FakeManyTierClient()
        ..controllerError = const ApiError(
          404,
          '{"message":"controller not enabled"}',
        );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.textContaining('Controller mode is off'), findsOneWidget);
      expect(find.textContaining('ApiError'), findsNothing);
      expect(find.textContaining('controller not enabled'), findsNothing);
      expect(find.text('Create controller network'), findsNothing);
    });

    testWidgets('keeps other controller failures as an error', (tester) async {
      final client = FakeManyTierClient()
        ..controllerError = const ApiError(500, 'database is locked');

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(
        find.text(
          'Could not load the controller networks. Database is locked.',
        ),
        findsOneWidget,
      );
      expect(find.text('Create controller network'), findsOneWidget);
    });
  });

  group('NetworksPage empty states', () {
    testWidgets('say what is missing', (tester) async {
      await tester.pumpWidget(_app(FakeManyTierClient()));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('No networks joined yet'), findsOneWidget);
      // The join form below is enough; no hint repeats it.
      expect(find.textContaining('below'), findsNothing);
      expect(find.text('Join a network'), findsOneWidget);
      expect(find.text('No peers yet'), findsOneWidget);
      expect(find.textContaining('observes'), findsNothing);
    });
  });

  group('NetworksPage status', () {
    testWidgets('says the node is offline only when it is', (tester) async {
      final client = FakeManyTierClient();

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('abcdef0123'), findsOneWidget);
      expect(find.text('Online'), findsNothing);
      expect(find.textContaining('Offline'), findsNothing);

      client.status_ = const ManyTierStatus(
        address: 'abcdef0123',
        version: '1.0.0',
        online: false,
        publicIdentity: 'abcdef0123:0:pub',
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(NetworksPage)),
      );
      await container.read(daemonConnectionProvider.notifier).refresh();
      await _settle(tester);

      expect(
        find.text(
          'Offline. No root server is answering, so this node cannot find '
          'new peers or get network settings.',
        ),
        findsOneWidget,
      );
      expect(find.byType(MBadge), findsNothing);
    });
  });

  group('NetworksPage networks', () {
    testWidgets('shows a network status only when it is not OK', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        networks: <ManyTierNetwork>[
          const ManyTierNetwork(
            id: '8056c2e21c000001',
            name: 'Earth',
            status: 'OK',
            assignedAddresses: <String>['10.147.17.5/24'],
            mac: '',
            mtu: 2800,
          ),
          const ManyTierNetwork(
            id: '8056c2e21c000002',
            name: 'Mars',
            status: 'ACCESS_DENIED',
            assignedAddresses: <String>[],
            mac: '',
            mtu: 2800,
          ),
          const ManyTierNetwork(
            id: '8056c2e21c000003',
            name: 'Venus',
            status: 'REQUESTING_CONFIGURATION',
            assignedAddresses: <String>[],
            mac: '',
            mtu: 2800,
          ),
        ],
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Earth'), findsOneWidget);
      expect(find.text('OK'), findsNothing);
      expect(find.text('Access denied'), findsOneWidget);
      expect(find.text('Requesting configuration'), findsOneWidget);
      expect(find.text('ACCESS_DENIED'), findsNothing);
    });

    testWidgets('a leave that outlives its row does not touch disposed state', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        networks: <ManyTierNetwork>[
          const ManyTierNetwork(
            id: '8056c2e21c000001',
            name: 'Earth',
            status: 'OK',
            assignedAddresses: <String>[],
            mac: '',
            mtu: 2800,
          ),
        ],
      );
      final gate = Completer<void>();
      client.leaveGate = gate;

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      await tester.tap(find.widgetWithText(MButton, 'Leave'));
      await _settle(tester);
      // The confirmation names the network, says what happens and gives
      // its ID.
      expect(find.text("Leave 'Earth'?"), findsOneWidget);
      expect(find.textContaining('You can join again'), findsOneWidget);
      expect(find.text('8056c2e21c000001'), findsNWidgets(2));
      await tester.tap(find.widgetWithText(MButton, 'Leave').last);
      await _settle(tester);
      expect(find.text('Leaving...'), findsOneWidget);

      // A poll lands while the request is in flight and drops the row.
      client.networks_ = <ManyTierNetwork>[];
      final container = ProviderScope.containerOf(
        tester.element(find.byType(NetworksPage)),
      );
      await container.read(daemonConnectionProvider.notifier).refresh();
      await _settle(tester);
      expect(find.text('Earth'), findsNothing);

      gate.complete();
      await _settle(tester);

      expect(tester.takeException(), isNull);
    });
  });

  group('NetworksPage names', () {
    testWidgets('shows the ID once when a network or member has no name', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        networks: <ManyTierNetwork>[
          const ManyTierNetwork(
            id: '8056c2e21c000001',
            name: '',
            status: 'OK',
            assignedAddresses: <String>[],
            mac: '',
            mtu: 2800,
          ),
        ],
        controllerNetworks: <ControllerNetwork>[_controllerNetwork(name: '')],
        controllerMembers: <String, List<ControllerMember>>{
          'abcdef0123000001': <ControllerMember>[_controllerMember(name: '')],
        },
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('(unnamed)'), findsNothing);
      expect(find.text('8056c2e21c000001'), findsOneWidget);
      expect(find.text('abcdef0123000001'), findsOneWidget);
      expect(find.text('feedface01'), findsOneWidget);
    });
  });

  group('NetworksPage peers', () {
    testWidgets('renders a peer as its address, role, latency and paths', (
      tester,
    ) async {
      final semantics = tester.ensureSemantics();

      try {
        final client = FakeManyTierClient(
          peers: const <ManyTierPeer>[
            ManyTierPeer(
              address: '1122334455',
              paths: <ManyTierPeerPath>[
                ManyTierPeerPath(
                  address: '192.0.2.1:9993',
                  active: true,
                  lastReceive: 0,
                ),
              ],
              latency: 42,
              role: 'ROOT',
            ),
          ],
        );

        await tester.pumpWidget(_app(client));
        await _useTallSurface(tester);
        await _settle(tester);

        expect(find.text('1122334455'), findsOneWidget);
        expect(find.text('Root'), findsOneWidget);
        expect(find.text('42 ms'), findsOneWidget);
        expect(find.text('1 path'), findsOneWidget);
        expect(
          find.bySemanticsLabel('Latency trend for 1122334455'),
          findsNothing,
        );
      } finally {
        semantics.dispose();
      }
    });
  });

  group('NetworksPage controller UI', () {
    testWidgets('keeps destructive row actions quiet', (tester) async {
      final client = FakeManyTierClient(
        networks: <ManyTierNetwork>[
          const ManyTierNetwork(
            id: '8056c2e21c000001',
            name: 'Earth',
            status: 'OK',
            assignedAddresses: <String>[],
            mac: '',
            mtu: 2800,
          ),
        ],
        controllerNetworks: <ControllerNetwork>[_controllerNetwork()],
        controllerMembers: <String, List<ControllerMember>>{
          'abcdef0123000001': <ControllerMember>[_controllerMember()],
        },
        moons: <Moon>[
          const Moon(id: 'aaaaaaaaaaaaaaaa', timestamp: 0, roots: <MoonRoot>[]),
        ],
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      MButtonVariant variantOf(Finder button) =>
          tester.widget<MButton>(button).variant;
      final leave = find.widgetWithText(MButton, 'Leave');
      final deletes = find.widgetWithText(MButton, 'Delete');
      expect(variantOf(leave), MButtonVariant.destructiveOutline);
      expect(deletes, findsNWidgets(2)); // the network's and the member's
      for (final Element button in deletes.evaluate()) {
        expect(
          (button.widget as MButton).variant,
          MButtonVariant.destructiveOutline,
        );
      }
      expect(
        variantOf(find.widgetWithText(MButton, 'Deorbit')),
        MButtonVariant.destructiveOutline,
      );

      // Only the confirming button of a confirmation is filled.
      await tester.tap(leave);
      await _settle(tester);
      expect(
        variantOf(find.widgetWithText(MButton, 'Leave').last),
        MButtonVariant.destructive,
      );
    });

    testWidgets('lists controller networks and members', (tester) async {
      final client = FakeManyTierClient(
        controllerNetworks: <ControllerNetwork>[_controllerNetwork()],
        controllerMembers: <String, List<ControllerMember>>{
          'abcdef0123000001': <ControllerMember>[
            _controllerMember(ipAssignments: const <String>['10.147.17.20']),
          ],
        },
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Controller'), findsOneWidget);
      expect(find.text('Earth'), findsOneWidget);
      expect(find.text('abcdef0123000001'), findsOneWidget);
      expect(find.text('Laptop'), findsOneWidget);
      expect(find.text('feedface01'), findsOneWidget);
      expect(find.text('Pending'), findsOneWidget);
      expect(find.text('Private'), findsNothing);
      expect(find.text('10.147.17.20'), findsOneWidget);
      // A network is a row like the joined ones, not a bordered card.
      expect(find.byType(MCard), findsNothing);
    });

    testWidgets('shows a node asking to join without a manual refresh', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        controllerNetworks: <ControllerNetwork>[_controllerNetwork()],
        controllerMembers: <String, List<ControllerMember>>{
          'abcdef0123000001': <ControllerMember>[],
        },
      );

      await tester.pumpWidget(
        _app(
          client,
          overrides: <Override>[
            controllerRefreshIntervalProvider.overrideWithValue(Duration.zero),
          ],
        ),
      );
      await _useTallSurface(tester);
      await _settle(tester);
      expect(find.text('No members yet'), findsOneWidget);

      // A node asks to join; the controller records it as pending.
      client.controllerMembers_['abcdef0123000001'] = <ControllerMember>[
        _controllerMember(),
      ];
      final container = ProviderScope.containerOf(
        tester.element(find.byType(NetworksPage)),
      );
      await container.read(daemonConnectionProvider.notifier).refresh();
      await _settle(tester);

      expect(find.text('feedface01'), findsOneWidget);
      expect(find.text('Pending'), findsOneWidget);
    });

    testWidgets('badges a network only when it is public', (tester) async {
      final client = FakeManyTierClient(
        controllerNetworks: <ControllerNetwork>[
          _controllerNetwork(private: false),
        ],
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      expect(find.text('Earth'), findsOneWidget);
      expect(find.text('Public'), findsOneWidget);
    });

    testWidgets('authorizes a member and edits its name and addresses', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        controllerNetworks: <ControllerNetwork>[_controllerNetwork()],
        controllerMembers: <String, List<ControllerMember>>{
          'abcdef0123000001': <ControllerMember>[_controllerMember()],
        },
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      final authorize = find.widgetWithText(MButton, 'Authorize');
      await tester.ensureVisible(authorize);
      await tester.tap(authorize);
      await _settle(tester);

      expect(find.text('Pending'), findsNothing);
      expect(find.text('Authorized'), findsNothing);
      expect(find.widgetWithText(MButton, 'Deauthorize'), findsOneWidget);

      // The member's own Edit; the network's comes first.
      final edit = find.widgetWithText(MButton, 'Edit').last;
      await tester.ensureVisible(edit);
      await tester.tap(edit);
      await _settle(tester);
      expect(find.text('Edit member'), findsOneWidget);
      // Enter adds a line rather than closing the keyboard.
      final addresses = find.descendant(
        of: find.byWidgetPredicate(
          (Widget w) => w is MTextField && w.semanticLabel == 'Addresses',
        ),
        matching: find.byType(EditableText),
      );
      expect(
        tester.widget<EditableText>(addresses).keyboardType,
        TextInputType.multiline,
      );
      final save = find.widgetWithText(MButton, 'Save');
      await tester.enterText(
        _textFieldWithPlaceholder('10.147.17.5/24'),
        '10.147.17.300',
      );
      await tester.pump();
      expect(tester.widget<MButton>(save).onPressed, isNull);
      await tester.enterText(
        _textFieldWithPlaceholder('10.147.17.5/24'),
        '10.147.17.30/24\n10.147.17.31',
      );
      await tester.enterText(_textFieldWithPlaceholder('Member name'), 'Desk');
      await tester.pump();
      await tester.tap(save);
      await _settle(tester);

      expect(find.text('10.147.17.30/24  10.147.17.31'), findsOneWidget);
      expect(find.text('Desk'), findsOneWidget);
    });

    testWidgets('edits the address pools and routes of a network', (
      tester,
    ) async {
      final client = FakeManyTierClient(
        controllerNetworks: <ControllerNetwork>[_controllerNetwork()],
      );

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      final edit = find.widgetWithText(MButton, 'Edit');
      await tester.ensureVisible(edit);
      await tester.tap(edit);
      await _settle(tester);

      final pools = find.byWidgetPredicate(
        (Widget w) => w is MTextField && w.semanticLabel == 'Address pools',
      );
      final routes = find.byWidgetPredicate(
        (Widget w) => w is MTextField && w.semanticLabel == 'Routes',
      );
      final save = find.widgetWithText(MButton, 'Save');
      for (final Finder field in <Finder>[pools, routes]) {
        final editable = find.descendant(
          of: field,
          matching: find.byType(EditableText),
        );
        expect(
          tester.widget<EditableText>(editable).keyboardType,
          TextInputType.multiline,
        );
      }

      final mtu = find.byWidgetPredicate(
        (Widget w) => w is MTextField && w.semanticLabel == 'MTU',
      );
      await tester.enterText(mtu, '100');
      await tester.pump();
      expect(find.text('Enter 1280 to 10000.'), findsOneWidget);
      expect(tester.widget<MButton>(save).onPressed, isNull);
      await tester.enterText(mtu, '2800');

      await tester.enterText(pools, '10.60.1.250-10.60.1.10');
      await tester.pump();
      expect(tester.widget<MButton>(save).onPressed, isNull);

      await tester.enterText(
        pools,
        '10.60.1.10-10.60.1.99\n10.60.1.200-10.60.1.250',
      );
      await tester.enterText(
        routes,
        '10.60.1.0/24\n10.70.0.0/16 via 10.60.1.1',
      );
      await tester.pump();
      expect(tester.widget<MButton>(save).onPressed, isNotNull);
      await tester.tap(save);
      await _settle(tester);

      expect(
        find.text('10.60.1.10-10.60.1.99  10.60.1.200-10.60.1.250'),
        findsOneWidget,
      );
      expect(
        find.text('10.60.1.0/24  10.70.0.0/16 via 10.60.1.1'),
        findsOneWidget,
      );
      final ControllerNetwork saved = client.controllerNetworks_.single;
      expect(saved.routes.last.via, '10.60.1.1');
    });

    testWidgets('creates and deletes a controller network', (tester) async {
      final client = FakeManyTierClient();

      await tester.pumpWidget(_app(client));
      await _useTallSurface(tester);
      await _settle(tester);

      // The network is created under this node's address, not one typed in.
      expect(_textFieldWithPlaceholder('10-digit node address'), findsNothing);
      final create = find.widgetWithText(MButton, 'Create');
      expect(tester.widget<MButton>(create).onPressed, isNull);
      await tester.enterText(_textFieldWithPlaceholder('Network name'), '  ');
      await tester.pump();
      expect(tester.widget<MButton>(create).onPressed, isNull);
      await tester.enterText(_textFieldWithPlaceholder('Network name'), 'Lab');
      await tester.pump();

      expect(tester.widget<MButton>(create).onPressed, isNotNull);
      await tester.ensureVisible(create);
      await tester.tap(create);
      await _settle(tester);

      expect(find.text('Lab'), findsOneWidget);
      expect(find.text('abcdef0123000001'), findsOneWidget);

      final delete = find.widgetWithText(MButton, 'Delete');
      await tester.ensureVisible(delete);
      await tester.tap(delete);
      await _settle(tester);
      expect(find.text("Delete 'Lab'?"), findsOneWidget);
      expect(find.textContaining('This cannot be undone.'), findsOneWidget);
      await tester.tap(find.widgetWithText(MButton, 'Delete').last);
      await _settle(tester);

      expect(find.text('Lab'), findsNothing);
      expect(find.text('No controller networks yet.'), findsOneWidget);
    });
  });
}
