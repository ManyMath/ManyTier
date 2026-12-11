/// Riverpod state for controller-mode networks and members.
///
/// Loaded once, refreshed after every create, update and delete, and again
/// with the connection's poll at most every [controllerRefreshIntervalProvider]:
/// members also change on their own, when a node asks to join or the
/// controller gives it an address from a pool.
library;

import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:zerotier/zerotier.dart';

import 'connection.dart';

class ControllerNetworkDetail {
  const ControllerNetworkDetail({required this.network, required this.members});

  final ControllerNetwork network;
  final List<ControllerMember> members;
}

class ControllerNetworksNotifier
    extends StateNotifier<AsyncValue<List<ControllerNetworkDetail>>> {
  ControllerNetworksNotifier(this._client) : super(const AsyncValue.loading()) {
    refresh();
  }

  final ManyTierClient _client;
  DateTime? _lastRefresh;
  bool _refreshing = false;

  /// Refreshes unless a refresh started less than [interval] ago or is
  /// still running.
  void refreshIfOlderThan(Duration interval) {
    final DateTime? last = _lastRefresh;
    if (_refreshing ||
        (last != null && DateTime.now().difference(last) < interval)) {
      return;
    }
    refresh();
  }

  Future<void> refresh() async {
    _lastRefresh = DateTime.now();
    _refreshing = true;
    try {
      final List<String> networkIds = await _client.controllerNetworkIds();
      final List<ControllerNetworkDetail> details = <ControllerNetworkDetail>[];
      for (final String networkId in networkIds) {
        final ControllerNetwork network = await _client.controllerNetwork(
          networkId,
        );
        final List<String> memberIds = await _client.controllerMemberIds(
          networkId,
        );
        final List<ControllerMember> members = <ControllerMember>[];
        for (final String memberId in memberIds) {
          members.add(await _client.controllerMember(networkId, memberId));
        }
        details.add(
          ControllerNetworkDetail(network: network, members: members),
        );
      }
      if (!mounted) return;
      state = AsyncValue.data(details);
    } on ManyTierException catch (e, st) {
      if (!mounted) return;
      state = AsyncValue.error(e, st);
    } finally {
      _refreshing = false;
    }
  }
}

/// How often the connection's poll also refreshes the controller networks.
final controllerRefreshIntervalProvider = Provider<Duration>(
  (ref) => const Duration(seconds: 10),
);

final controllerNetworksProvider =
    StateNotifierProvider<
      ControllerNetworksNotifier,
      AsyncValue<List<ControllerNetworkDetail>>
    >((ref) {
      final notifier = ControllerNetworksNotifier(
        ref.watch(manyTierClientProvider),
      );
      final Duration interval = ref.watch(controllerRefreshIntervalProvider);
      ref.listen<AsyncValue<DaemonConnection>>(daemonConnectionProvider, (
        _,
        AsyncValue<DaemonConnection> next,
      ) {
        if (next.valueOrNull is DaemonConnected) {
          notifier.refreshIfOlderThan(interval);
        }
      });
      return notifier;
    });
