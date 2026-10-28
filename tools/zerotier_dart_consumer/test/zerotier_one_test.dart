// Manual probe against an official zerotier-one; not part of the gate.
//
//   zerotier-one -U -p<port> <empty home with local.conf>
//   ZEROTIER_ONE_API_PORT=<port> ZEROTIER_ONE_TOKEN_FILE=<home>/authtoken.secret \
//     dart test test/zerotier_one_test.dart
//
// It asserts the compatibility table in packages/zerotier/README.md,
// including the operations known to fail, so a change on either side shows.
import 'dart:io';

import 'package:test/test.dart';
import 'package:zerotier/zerotier.dart';

void main() {
  final port = int.tryParse(
    Platform.environment['ZEROTIER_ONE_API_PORT'] ?? '',
  );
  final tokenFile = Platform.environment['ZEROTIER_ONE_TOKEN_FILE'];

  group(
    'HttpManyTierClient against zerotier-one',
    () {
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
        expect(await client.peers(), isA<List<ManyTierPeer>>());
        expect(await client.networks(), isA<List<ManyTierNetwork>>());
        expect(await client.moons(), isA<List<Moon>>());
        expect(await client.controllerNetworkIds(), isA<List<String>>());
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

      test(
        'manages a controller network; member models do not parse',
        () async {
          final address = (await client.status()).address;
          final created = await client.createControllerNetwork(
            address,
            update: const ControllerNetworkUpdate(name: 'zerotier-one-probe'),
          );
          var deleted = false;
          addTearDown(() async {
            if (!deleted) await client.deleteControllerNetwork(created.id);
          });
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
            'zerotier-one-probe',
          );
          expect(await client.controllerNetworkIds(), contains(created.id));

          // zerotier-one stores the member but answers with `nwid`, not
          // `networkId`, so the model rejects the body.
          await expectLater(
            client.updateControllerMember(
              created.id,
              address,
              const ControllerMemberUpdate(authorized: true),
            ),
            throwsA(isA<ApiError>()),
          );
          expect(
            await client.controllerMemberIds(created.id),
            contains(address),
          );
          await expectLater(
            client.controllerMember(created.id, address),
            throwsA(isA<ApiError>()),
          );
          await client.deleteControllerMember(created.id, address);
          // Answers {"result":true}, which the client does not parse.
          await client.leaveNetwork(created.id);

          expect(
            (await client.deleteControllerNetwork(created.id)).id,
            created.id,
          );
          deleted = true;
        },
      );
    },
    skip: port == null || tokenFile == null
        ? 'Set ZEROTIER_ONE_API_PORT and ZEROTIER_ONE_TOKEN_FILE.'
        : false,
  );
}
