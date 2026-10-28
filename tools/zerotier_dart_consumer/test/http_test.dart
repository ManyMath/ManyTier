import 'dart:io';

import 'package:test/test.dart';
import 'package:zerotier/zerotier.dart';

void main() {
  final port = int.tryParse(
    Platform.environment['ZEROTIER_TEST_API_PORT'] ?? '',
  );
  final tokenFile = Platform.environment['ZEROTIER_TEST_TOKEN_FILE'];
  final moonId = Platform.environment['ZEROTIER_TEST_MOON_ID'];
  final skip = port == null || tokenFile == null || moonId == null
      ? 'Set ZEROTIER_TEST_API_PORT, ZEROTIER_TEST_TOKEN_FILE and '
            'ZEROTIER_TEST_MOON_ID for a running manytier service.'
      : null;

  group('HttpManyTierClient against manytier service', () {
    late HttpManyTierClient client;
    setUp(() {
      client = HttpManyTierClient(
        port: port!,
        token: File(tokenFile!).readAsStringSync().trim(),
      );
    });
    tearDown(() => client.close());

    test('reads node state', () async {
      final status = await client.status();
      expect(status.address, matches(nodeAddressPattern));
      expect(status.publicIdentity, startsWith('${status.address}:0:'));
      expect(await client.peers(), isA<List<ManyTierPeer>>());
      expect(await client.networks(), isA<List<ManyTierNetwork>>());
    });

    test('rejects a wrong token', () async {
      final wrong = HttpManyTierClient(port: port!, token: '0' * 24);
      addTearDown(wrong.close);
      await expectLater(wrong.status(), throwsA(isA<Unauthorized>()));
    });

    test('answers a CORS preflight without allowing the origin', () async {
      final raw = HttpClient();
      addTearDown(raw.close);
      final request = await raw.openUrl(
        'OPTIONS',
        Uri.parse('http://127.0.0.1:$port/status'),
      );
      request.headers
        ..set('Origin', 'http://localhost:8080')
        ..set('Access-Control-Request-Method', 'GET')
        ..set('Access-Control-Request-Headers', 'x-zt1-auth');
      final response = await request.close();
      await response.drain<void>();
      expect(response.headers.value('access-control-allow-origin'), isNull);
    });

    test('manages a controller network, membership and a join', () async {
      final address = (await client.status()).address;
      final created = await client.createControllerNetwork(
        address,
        update: const ControllerNetworkUpdate(name: 'archive-consumer'),
      );
      var deleted = false;
      addTearDown(() async {
        if (!deleted) await client.deleteControllerNetwork(created.id);
      });
      expect(created.id, startsWith(address));
      expect(await client.controllerNetworkIds(), contains(created.id));

      final updated = await client.updateControllerNetwork(
        created.id,
        const ControllerNetworkUpdate(
          private: true,
          mtu: 2800,
          v4AssignMode: <String, dynamic>{'zt': true},
          ipAssignmentPools: <ControllerIpPool>[
            ControllerIpPool(
              ipRangeStart: '10.147.20.1',
              ipRangeEnd: '10.147.20.254',
            ),
          ],
          routes: <ControllerRoute>[
            ControllerRoute(target: '10.147.20.0/24', via: null),
          ],
        ),
      );
      expect(updated.routes.single.target, '10.147.20.0/24');
      expect(updated.ipAssignmentPools.single.ipRangeStart, '10.147.20.1');
      expect(updated.private, isTrue);
      expect(updated.mtu, 2800);
      expect(updated.v4AssignMode['zt'], isTrue);
      expect(
        (await client.controllerNetwork(created.id)).name,
        'archive-consumer',
      );

      final joined = await client.joinNetwork(created.id);
      expect(joined.id, created.id);
      expect(
        (await client.networks()).map((network) => network.id),
        contains(created.id),
      );

      final member = await client.updateControllerMember(
        created.id,
        address,
        const ControllerMemberUpdate(authorized: true, name: 'self'),
      );
      expect(member.authorized, isTrue);
      expect(await client.controllerMemberIds(created.id), contains(address));
      expect((await client.controllerMember(created.id, address)).name, 'self');
      await client.deleteControllerMember(created.id, address);

      await client.leaveNetwork(created.id);
      expect(
        (await client.networks()).map((network) => network.id),
        isNot(contains(created.id)),
      );
      expect((await client.deleteControllerNetwork(created.id)).id, created.id);
      deleted = true;
    });

    test('orbits and deorbits a moon from moons.d', () async {
      final moon = await client.orbitMoon(moonId!);
      expect(moon.id, moonId);
      expect(moon.roots, isNotEmpty);
      expect((await client.moons()).map((m) => m.id), contains(moonId));
      await client.deorbitMoon(moonId);
      expect((await client.moons()).map((m) => m.id), isNot(contains(moonId)));
    });
  }, skip: skip);
}
