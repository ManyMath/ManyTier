// Reads status, joined networks and peers from a running service.
//
//   dart run example/zerotier_example.dart [--host 127.0.0.1] [--port 9993]
//       [--token-file <path>]
//
// The token comes from --token-file, then the ZEROTIER_AUTH_TOKEN
// environment variable, then the ManyTier data directories probed by
// discoverAuthToken(). It is sent to the service and never printed.
import 'dart:io';

import 'package:zerotier/zerotier.dart';

Future<void> main(List<String> args) async {
  String option(String name, String fallback) {
    final index = args.indexOf(name);
    return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
  }

  final tokenFile = option('--token-file', '');
  if (tokenFile.isNotEmpty && !File(tokenFile).existsSync()) {
    stderr.writeln('No token file at $tokenFile.');
    exitCode = 1;
    return;
  }
  final token = tokenFile.isNotEmpty
      ? File(tokenFile).readAsStringSync().trim()
      : Platform.environment['ZEROTIER_AUTH_TOKEN'] ??
            await discoverAuthToken();
  final client = HttpManyTierClient(
    host: option('--host', '127.0.0.1'),
    port: int.parse(option('--port', '9993')),
    token: token,
  );
  try {
    final status = await client.status();
    print(
      'node ${status.address} version ${status.version} '
      '${status.online ? 'online' : 'offline'}',
    );

    final networks = await client.networks();
    print('${networks.length} joined network(s)');
    for (final network in networks) {
      print(
        '  ${network.id} ${network.status} '
        '${network.assignedAddresses.join(', ')}',
      );
    }

    final peers = await client.peers();
    print('${peers.length} peer(s)');
    for (final peer in peers) {
      print('  ${peer.address} ${peer.role} latency ${peer.latency} ms');
    }
  } on Unauthorized {
    stderr.writeln('The service rejected the auth token.');
    exitCode = 1;
  } on ApiError catch (error) {
    stderr.writeln('The service answered ${error.status}: ${error.message}');
    exitCode = 1;
  } on ServiceUnreachable catch (error) {
    stderr.writeln('No service answered: ${error.message}');
    exitCode = 1;
  } finally {
    client.close();
  }
}
