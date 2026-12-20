/// App-managed lifecycle helpers for the embedded node runtime.
library;

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:zerotier/embedded.dart';
import 'package:zerotier/virtual_network.dart';

import '../embedded/embedded_virtual_network_channel.dart';
import 'service_lifecycle.dart';

typedef EmbeddedVirtualNetworkFactoryResolver =
    Future<EmbeddedVirtualNetworkFactory> Function();

/// How often the action counters are published while a runtime is running.
const Duration embeddedRuntimeActionPublishInterval = Duration(
  milliseconds: 250,
);

class StartedEmbeddedRuntime {
  const StartedEmbeddedRuntime({
    required this.config,
    required this.address,
    required this.actions,
    required this.receiveVirtualPacket,
    required this.close,
  });

  factory StartedEmbeddedRuntime.fromRuntime(EmbeddedNodeRuntime runtime) {
    return StartedEmbeddedRuntime(
      config: runtime.config,
      address: runtime.address,
      actions: runtime.actions,
      receiveVirtualPacket: (networkId, packet) {
        return runtime.host.receiveVirtualPacket(networkId, packet);
      },
      close: runtime.close,
    );
  }

  final EmbeddedNodeRuntimeConfig config;
  final Uint8List address;
  final Stream<EmbeddedNodeAction> actions;
  final EmbeddedVirtualPacketSink receiveVirtualPacket;
  final Future<void> Function() close;

  String get addressHex => _hex(address);
}

abstract interface class EmbeddedRuntimeStarter {
  bool get isSupported;
  String? get unsupportedReason;
  String get defaultDataDir;

  String preview(EmbeddedNodeRuntimeConfig config);
  Future<StartedEmbeddedRuntime> start(EmbeddedNodeRuntimeConfig config);
}

class NativeEmbeddedRuntimeStarter implements EmbeddedRuntimeStarter {
  NativeEmbeddedRuntimeStarter({
    required this.defaultDataDir,
    Future<EmbeddedNodeRuntime> Function(EmbeddedNodeRuntimeConfig config)?
    startRuntime,
  }) : _startRuntime = startRuntime ?? startNativeEmbeddedNodeRuntime;

  final Future<EmbeddedNodeRuntime> Function(EmbeddedNodeRuntimeConfig config)
  _startRuntime;

  @override
  final String defaultDataDir;

  @override
  bool get isSupported => embeddedNodeRuntimeEntryPointSupported;

  @override
  String? get unsupportedReason =>
      embeddedNodeRuntimeEntryPointUnsupportedReason;

  @override
  String preview(EmbeddedNodeRuntimeConfig config) {
    return 'Data ${config.dataDir}  UDP ${config.udpHost}:${config.udpPort}';
  }

  @override
  Future<StartedEmbeddedRuntime> start(EmbeddedNodeRuntimeConfig config) async {
    if (!isSupported) {
      throw EmbeddedRuntimeUnavailable(
        unsupportedReason ?? 'Embedded node runtime is unavailable.',
      );
    }
    final EmbeddedNodeRuntime runtime;
    try {
      runtime = await _startRuntime(config);
    } on EmbeddedNodeException catch (e) {
      // A missing native library is a packaging fault. Its message lists
      // library paths, which belong in the log, not on screen.
      if (!e.message.startsWith('Failed to load')) rethrow;
      debugPrint(e.message);
      throw const EmbeddedRuntimeUnavailable(
        'This copy of ManyTier cannot run the embedded node.',
      );
    }
    return StartedEmbeddedRuntime.fromRuntime(runtime);
  }
}

class EmbeddedRuntimeUnavailable implements Exception {
  const EmbeddedRuntimeUnavailable(this.message);

  final String message;

  @override
  String toString() => message;
}

class EmbeddedRuntimeLifecycleState {
  const EmbeddedRuntimeLifecycleState({
    this.starting = false,
    this.stopping = false,
    this.runtime,
    this.error,
    this.actionCount = 0,
    this.lastAction,
  });

  final bool starting;
  final bool stopping;
  final StartedEmbeddedRuntime? runtime;
  final String? error;
  final int actionCount;
  final EmbeddedNodeAction? lastAction;

  bool get isRunning => runtime != null;
  bool get canStop => runtime != null && !stopping;

  EmbeddedRuntimeLifecycleState copyWith({
    bool? starting,
    bool? stopping,
    StartedEmbeddedRuntime? runtime,
    bool clearRuntime = false,
    String? error,
    bool clearError = false,
    int? actionCount,
    EmbeddedNodeAction? lastAction,
    bool clearLastAction = false,
  }) {
    return EmbeddedRuntimeLifecycleState(
      starting: starting ?? this.starting,
      stopping: stopping ?? this.stopping,
      runtime: clearRuntime ? null : runtime ?? this.runtime,
      error: clearError ? null : error ?? this.error,
      actionCount: actionCount ?? this.actionCount,
      lastAction: clearLastAction ? null : lastAction ?? this.lastAction,
    );
  }
}

final embeddedRuntimeStarterProvider = Provider<EmbeddedRuntimeStarter>((ref) {
  final serviceStarter = ref.watch(manyTierServiceStarterProvider);
  return NativeEmbeddedRuntimeStarter(
    defaultDataDir: serviceStarter.defaultDataDir,
  );
});

final embeddedVirtualNetworkFactoryResolverProvider =
    Provider<EmbeddedVirtualNetworkFactoryResolver>((ref) {
      return _resolveDefaultEmbeddedVirtualNetworkFactory;
    });

final embeddedVirtualNetworkSupportProvider =
    FutureProvider<EmbeddedVirtualNetworkSupport>((ref) async {
      final factory = await ref.watch(
        embeddedVirtualNetworkFactoryResolverProvider,
      )();
      try {
        if (factory is MethodChannelEmbeddedVirtualNetworkFactory) {
          return await factory.checkSupport();
        }
        return EmbeddedVirtualNetworkSupport(
          isSupported: factory.isSupported,
          reason: factory.unsupportedReason,
        );
      } finally {
        await _disposeVirtualNetworkFactory(factory);
      }
    });

final embeddedRuntimeLifecycleProvider =
    StateNotifierProvider<
      EmbeddedRuntimeLifecycleController,
      EmbeddedRuntimeLifecycleState
    >((ref) {
      return EmbeddedRuntimeLifecycleController(ref);
    });

class EmbeddedRuntimeLifecycleController
    extends StateNotifier<EmbeddedRuntimeLifecycleState> {
  EmbeddedRuntimeLifecycleController(this._ref)
    : super(const EmbeddedRuntimeLifecycleState());

  final Ref _ref;
  StreamSubscription<EmbeddedNodeAction>? _actions;
  EmbeddedVirtualNetworkCoordinator? _virtualNetworks;
  int _unpublishedActions = 0;
  EmbeddedNodeAction? _unpublishedLastAction;
  Timer? _actionPublishTimer;

  EmbeddedRuntimeStarter get _starter =>
      _ref.read(embeddedRuntimeStarterProvider);

  String? unavailableReason() {
    if (!_starter.isSupported) {
      return _starter.unsupportedReason ??
          'Embedded node runtime is unavailable.';
    }
    return null;
  }

  EmbeddedNodeRuntimeConfig startConfig({
    String? dataDir,
    String udpHost = '0.0.0.0',
    int udpPort = 9993,
    String? libraryPath,
  }) {
    return EmbeddedNodeRuntimeConfig(
      dataDir: dataDir ?? _starter.defaultDataDir,
      udpHost: udpHost,
      udpPort: udpPort,
      libraryPath: libraryPath,
    );
  }

  String preview({EmbeddedNodeRuntimeConfig? config}) {
    return _starter.preview(config ?? startConfig());
  }

  Future<void> start({EmbeddedNodeRuntimeConfig? config}) async {
    if (state.starting || state.runtime != null) return;
    final reason = unavailableReason();
    if (reason != null) {
      state = state.copyWith(error: reason);
      return;
    }
    final startConfig = config ?? this.startConfig();
    _discardUnpublishedActions();
    state = state.copyWith(
      starting: true,
      clearError: true,
      actionCount: 0,
      clearLastAction: true,
    );
    try {
      final runtime = await _starter.start(startConfig);
      EmbeddedVirtualNetworkFactory? virtualNetworkFactory;
      var factoryOwnedByCoordinator = false;
      try {
        virtualNetworkFactory = await _ref.read(
          embeddedVirtualNetworkFactoryResolverProvider,
        )();
        if (!mounted) {
          await _disposeVirtualNetworkFactory(virtualNetworkFactory);
          await runtime.close();
          return;
        }
        final previousVirtualNetworks = _virtualNetworks;
        _virtualNetworks = null;
        unawaited(_actions?.cancel());
        _actions = null;
        await previousVirtualNetworks?.close();
        _virtualNetworks = EmbeddedVirtualNetworkCoordinator(
          factory: virtualNetworkFactory,
          packetSink: runtime.receiveVirtualPacket,
          nodeAddress: runtime.address,
          onError: (error, stackTrace) {
            if (!mounted) return;
            state = state.copyWith(error: '$error');
          },
        );
        factoryOwnedByCoordinator = true;
      } catch (_) {
        if (!factoryOwnedByCoordinator) {
          await _disposeVirtualNetworkFactory(virtualNetworkFactory);
        }
        await runtime.close();
        rethrow;
      }
      _actions = runtime.actions.listen(
        _handleRuntimeAction,
        onError: (Object error, StackTrace stackTrace) {
          state = state.copyWith(error: '$error');
        },
      );
      state = EmbeddedRuntimeLifecycleState(runtime: runtime);
    } on EmbeddedRuntimeUnavailable catch (e) {
      state = EmbeddedRuntimeLifecycleState(error: e.message);
    } on Object catch (e) {
      state = EmbeddedRuntimeLifecycleState(error: '$e');
    }
  }

  Future<void> stop() async {
    final runtime = state.runtime;
    if (runtime == null || state.stopping) return;
    state = state.copyWith(stopping: true, clearError: true);
    try {
      unawaited(_actions?.cancel());
      _actions = null;
      _publishActions();
      final virtualNetworks = _virtualNetworks;
      _virtualNetworks = null;
      await virtualNetworks?.close();
      await runtime.close();
      state = const EmbeddedRuntimeLifecycleState();
    } on Object catch (e) {
      state = state.copyWith(stopping: false, error: '$e');
    }
  }

  void _handleRuntimeAction(EmbeddedNodeAction action) {
    // Every inbound frame is an action; publishing each one would rebuild
    // the dashboard per packet, so the counters go out on a timer.
    _unpublishedActions++;
    _unpublishedLastAction = action;
    _actionPublishTimer ??= Timer(
      embeddedRuntimeActionPublishInterval,
      _publishActions,
    );
    if (state.error != null) {
      state = state.copyWith(clearError: true);
    }
    final virtualNetworks = _virtualNetworks;
    if (virtualNetworks != null) {
      unawaited(_routeVirtualNetworkAction(virtualNetworks, action));
    }
  }

  Future<void> _routeVirtualNetworkAction(
    EmbeddedVirtualNetworkCoordinator virtualNetworks,
    EmbeddedNodeAction action,
  ) async {
    try {
      await virtualNetworks.handleAction(action);
    } on Object catch (e) {
      if (!mounted) return;
      state = state.copyWith(error: '$e');
    }
  }

  void _publishActions() {
    _actionPublishTimer?.cancel();
    _actionPublishTimer = null;
    if (!mounted || _unpublishedActions == 0) return;
    state = state.copyWith(
      actionCount: state.actionCount + _unpublishedActions,
      lastAction: _unpublishedLastAction,
    );
    _unpublishedActions = 0;
    _unpublishedLastAction = null;
  }

  void _discardUnpublishedActions() {
    _actionPublishTimer?.cancel();
    _actionPublishTimer = null;
    _unpublishedActions = 0;
    _unpublishedLastAction = null;
  }

  @override
  void dispose() {
    _discardUnpublishedActions();
    unawaited(_actions?.cancel());
    unawaited(_virtualNetworks?.close());
    final runtime = state.runtime;
    if (runtime != null) {
      unawaited(runtime.close());
    }
    super.dispose();
  }
}

Future<EmbeddedVirtualNetworkFactory>
_resolveDefaultEmbeddedVirtualNetworkFactory() async {
  final factory = MethodChannelEmbeddedVirtualNetworkFactory();
  final support = await factory.checkSupport();
  if (support.isSupported) {
    return factory;
  }
  await factory.dispose();
  return UnsupportedEmbeddedVirtualNetworkFactory(
    unsupportedReason:
        support.reason ?? 'Native virtual network devices are unavailable.',
  );
}

Future<void> _disposeVirtualNetworkFactory(
  EmbeddedVirtualNetworkFactory? factory,
) async {
  if (factory is DisposableEmbeddedVirtualNetworkFactory) {
    await factory.dispose();
  }
}

String _hex(List<int> bytes) {
  const digits = '0123456789abcdef';
  return bytes
      .map((byte) => '${digits[(byte >> 4) & 0x0f]}${digits[byte & 0x0f]}')
      .join();
}
