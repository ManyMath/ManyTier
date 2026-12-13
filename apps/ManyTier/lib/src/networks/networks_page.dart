import 'dart:convert';

import 'package:flutter/widgets.dart';
import 'package:flutter_hooks/flutter_hooks.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:manyui/manyui.dart';
import 'package:manyui_hooks/manyui_hooks.dart';
import 'package:zerotier/zerotier.dart';

import '../branding.dart';
import '../connections/connections_dialog.dart';
import '../embedded/embedded_virtual_network_channel.dart';
import '../state/connection.dart';
import '../state/controller_networks.dart';
import '../state/embedded_runtime_lifecycle.dart';
import '../state/moons.dart';
import '../state/service_lifecycle.dart';
import '../state/service_registration.dart';
import '../theme.dart';

/// Daemon-control dashboard: service status, joined networks, peers.
class NetworksPage extends HookConsumerWidget {
  const NetworksPage({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final connection = ref.watch(daemonConnectionProvider);
    final settings = ref.watch(connectionSettingsProvider);

    return MScaffold(
      header: MAppHeader(
        title: 'ManyTier',
        // Which node the console is talking to.
        subtitle: settings.label,
        leading: const ManyTierMark(),
        actions: <Widget>[
          MButton(
            variant: MButtonVariant.ghost,
            onPressed: () => showConnectionsDialog(context),
            semanticLabel: 'Connections',
            child: const Text('Connections'),
          ),
          const ThemeToggleButton(),
        ],
      ),
      body: switch (connection) {
        AsyncData<DaemonConnection>(:final value) => switch (value) {
          DaemonNotRunning() => const _CenteredState(child: _NotRunningView()),
          DaemonUnauthorized() => const _CenteredState(
            child: _UnauthorizedView(),
          ),
          DaemonConnected() => _Dashboard(connection: value),
        },
        AsyncError<DaemonConnection>(:final error) => _CenteredState(
          child: _ErrorView(error: error),
        ),
        _ => Center(
          child: Text(
            'Connecting to the service...',
            style: theme.typography.bodySmall.copyWith(
              color: theme.colors.mutedForeground,
            ),
          ),
        ),
      },
    );
  }
}

/// Where a saved connection points, as people type it.
String _hostPort(SavedConnection settings) =>
    settings.host.contains(':') && !settings.host.startsWith('[')
    ? '[${settings.host}]:${settings.port}'
    : '${settings.host}:${settings.port}';

/// Centers the not-running, unauthorized and error states on the page.
class _CenteredState extends StatelessWidget {
  const _CenteredState({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 480),
          child: child,
        ),
      ),
    );
  }
}

/// Not running, as seen by a web console whose server talks to the service:
/// the operator fixes it on that server's host, not in this browser.
class _ConsoleServerNotReachingView extends ConsumerWidget {
  const _ConsoleServerNotReachingView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Service not reachable', style: theme.typography.headlineSmall),
        const SizedBox(height: 12),
        Text(
          "The console's server could not reach the ManyTier service. On the "
          'server, check that manytier service is running and that the '
          'server forwards to its API port.',
          style: theme.typography.bodySmall.copyWith(
            color: theme.colors.mutedForeground,
          ),
        ),
        const SizedBox(height: 24),
        MActionRow(
          children: <Widget>[
            MButton(
              variant: MButtonVariant.outline,
              onPressed: () =>
                  ref.read(daemonConnectionProvider.notifier).refresh(),
              child: const Text('Retry'),
            ),
          ],
        ),
      ],
    );
  }
}

class _NotRunningView extends ConsumerWidget {
  const _NotRunningView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (ref.watch(throughConsoleServerProvider)) {
      return const _ConsoleServerNotReachingView();
    }
    return const _ServiceNotRunningView();
  }
}

class _ServiceNotRunningView extends HookConsumerWidget {
  const _ServiceNotRunningView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final settings = ref.watch(connectionSettingsProvider);
    final lifecycle = ref.watch(serviceLifecycleProvider);
    final registration = ref.watch(serviceRegistrationProvider);
    final lifecycleController = ref.read(serviceLifecycleProvider.notifier);
    final registrationController = ref.read(
      serviceRegistrationProvider.notifier,
    );
    final unavailableReason = lifecycleController.unavailableReason(settings);
    final registrationUnavailableReason = registrationController
        .unavailableReason(settings);
    // What this platform can do at all. In a browser, for one, the app cannot
    // start a process, register a login service or run a node itself, so it
    // offers none of them. A reason that depends on the connection (a remote
    // host) is still shown beside its disabled control.
    final bool canStartService = ref
        .watch(manyTierServiceStarterProvider)
        .isSupported;
    final bool canRegisterService = ref
        .watch(manyTierServiceRegistrarProvider)
        .isSupported;
    final bool canEmbedNode = ref
        .watch(embeddedRuntimeStarterProvider)
        .isSupported;
    useEffect(() {
      Future<void>.microtask(
        () => ref.read(serviceRegistrationProvider.notifier).refresh(settings),
      );
      return null;
    }, <Object?>[settings.id, settings.host, settings.port]);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Service not running', style: theme.typography.headlineSmall),
        const SizedBox(height: 12),
        Text(
          canStartService
              ? 'ManyTier could not reach the service at '
                    '${_hostPort(settings)}. Start it from this app or in a '
                    'terminal, then retry:'
              : 'ManyTier could not reach the service at '
                    '${_hostPort(settings)}. Start it in a terminal, then '
                    'retry:',
          style: theme.typography.bodySmall.copyWith(
            color: theme.colors.mutedForeground,
          ),
        ),
        const SizedBox(height: 12),
        Text(
          lifecycleController.commandPreview(settings),
          style: theme.typography.code,
        ),
        if (canRegisterService) ...<Widget>[
          const SizedBox(height: 16),
          _LaunchAgentStatus(
            registration: registration,
            unavailableReason: registrationUnavailableReason,
          ),
        ],
        if (canEmbedNode) ...<Widget>[
          const SizedBox(height: 16),
          const _EmbeddedRuntimePanel(),
        ],
        if (canStartService && unavailableReason != null) ...<Widget>[
          const SizedBox(height: 12),
          Text(
            unavailableReason,
            style: theme.typography.bodySmall.copyWith(
              color: theme.colors.mutedForeground,
            ),
          ),
        ],
        if (lifecycle.error != null) ...<Widget>[
          const SizedBox(height: 12),
          MAlert(variant: MAlertVariant.destructive, message: lifecycle.error!),
        ],
        const SizedBox(height: 24),
        MActionRow(
          children: <Widget>[
            MButton(
              variant: MButtonVariant.outline,
              onPressed: () =>
                  ref.read(daemonConnectionProvider.notifier).refresh(),
              child: const Text('Retry'),
            ),
            if (canStartService)
              MButton(
                onPressed:
                    lifecycle.starting ||
                        unavailableReason != null ||
                        lifecycle.startedService != null
                    ? null
                    : () async {
                        await ref
                            .read(serviceLifecycleProvider.notifier)
                            .start(settings);
                        await Future<void>.delayed(
                          const Duration(milliseconds: 250),
                        );
                        if (!context.mounted) return;
                        await ref
                            .read(daemonConnectionProvider.notifier)
                            .refresh();
                      },
                child: Text(
                  lifecycle.starting ? 'Starting...' : 'Start service',
                ),
              ),
            if (canRegisterService && registration.installed)
              MButton(
                variant: MButtonVariant.destructiveOutline,
                onPressed: registration.busy
                    ? null
                    : () async {
                        await ref
                            .read(serviceRegistrationProvider.notifier)
                            .uninstall();
                        if (!context.mounted) return;
                        await ref
                            .read(daemonConnectionProvider.notifier)
                            .refresh();
                      },
                child: Text(
                  registration.uninstalling
                      ? 'Removing...'
                      : 'Remove login service',
                ),
              )
            else if (canRegisterService)
              MButton(
                variant: MButtonVariant.outline,
                onPressed:
                    registration.busy || registrationUnavailableReason != null
                    ? null
                    : () async {
                        await ref
                            .read(serviceRegistrationProvider.notifier)
                            .install(settings);
                        await Future<void>.delayed(
                          const Duration(milliseconds: 250),
                        );
                        if (!context.mounted) return;
                        await ref
                            .read(daemonConnectionProvider.notifier)
                            .refresh();
                      },
                child: Text(
                  registration.installing
                      ? 'Installing...'
                      : 'Install at login',
                ),
              ),
          ],
        ),
      ],
    );
  }
}

class _UnauthorizedView extends ConsumerWidget {
  const _UnauthorizedView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (ref.watch(throughConsoleServerProvider)) {
      return const _ConsoleServerUnauthorizedView();
    }
    return const _TokenRejectedView();
  }
}

/// The service refused the token a web console's server adds. That server
/// sends its own token in place of any typed here, so there is no field.
class _ConsoleServerUnauthorizedView extends StatelessWidget {
  const _ConsoleServerUnauthorizedView();

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Unauthorized', style: theme.typography.headlineSmall),
        const SizedBox(height: 12),
        Text(
          "The ManyTier service refused the token the console's server "
          'sends. On the server, check that it reads authtoken.secret from '
          "the service's data directory.",
          style: theme.typography.bodySmall.copyWith(
            color: theme.colors.mutedForeground,
          ),
        ),
      ],
    );
  }
}

class _TokenRejectedView extends HookConsumerWidget {
  const _TokenRejectedView();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final token = useState('');
    final settings = ref.watch(connectionSettingsProvider);
    final probed = probedTokenPaths();
    final tokenFocus = useFocusNode();

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Unauthorized', style: theme.typography.headlineSmall),
        const SizedBox(height: 12),
        Text(
          'The service at ${_hostPort(settings)} rejected the auth token. '
          'Paste the contents of authtoken.secret from its data directory.',
          style: theme.typography.bodySmall.copyWith(
            color: theme.colors.mutedForeground,
          ),
        ),
        const SizedBox(height: 16),
        MField(
          label: 'Auth token',
          focusNode: tokenFocus,
          child: MTextField(
            focusNode: tokenFocus,
            placeholder: '48-character token',
            semanticLabel: 'Auth token',
            obscureText: true,
            onChanged: (value) => token.value = value,
          ),
        ),
        const SizedBox(height: 16),
        MButton(
          onPressed: token.value.trim().isEmpty
              ? null
              : () {
                  ref
                      .read(connectionsControllerProvider)
                      .update(
                        settings.copyWith(manualToken: token.value.trim()),
                      );
                },
          child: const Text('Use token'),
        ),
        if (probed.isNotEmpty) ...<Widget>[
          const SizedBox(height: 16),
          Text(
            'Looked for authtoken.secret at:',
            style: theme.typography.caption.copyWith(
              color: theme.colors.mutedForeground,
            ),
          ),
          const SizedBox(height: 4),
          for (final String path in probed)
            Text(
              path,
              style: theme.typography.caption.copyWith(
                color: theme.colors.mutedForeground,
              ),
            ),
        ],
      ],
    );
  }
}

class _ErrorView extends ConsumerWidget {
  const _ErrorView({required this.error});

  final Object error;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Could not load this node', style: theme.typography.headlineSmall),
        const SizedBox(height: 12),
        MAlert(
          variant: MAlertVariant.destructive,
          message: _errorDetail(error),
        ),
        const SizedBox(height: 24),
        MButton(
          variant: MButtonVariant.outline,
          onPressed: () =>
              ref.read(daemonConnectionProvider.notifier).refresh(),
          child: const Text('Retry'),
        ),
      ],
    );
  }
}

/// Space between two sections of the dashboard. Sections are set apart by
/// their heading and this gap, not by a box around each.
const double _sectionGap = 32;

/// The connected dashboard: networks + join on one side, status + peers on
/// the other (side by side at >= 900 px, stacked below that).
class _Dashboard extends StatelessWidget {
  const _Dashboard({required this.connection});

  final DaemonConnected connection;

  @override
  Widget build(BuildContext context) {
    final networksColumn = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _NetworksSection(networks: connection.networks),
        const SizedBox(height: 24),
        const _JoinForm(),
      ],
    );
    final statusColumn = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _StatusSection(status: connection.status),
        const _ManagedServiceSection(),
        const _LoginServiceSection(),
        const _EmbeddedNodeSection(),
        const SizedBox(height: _sectionGap),
        _PeersSection(peers: connection.peers),
        const SizedBox(height: _sectionGap),
        _ControllerSection(nodeAddress: connection.status.address),
        const SizedBox(height: _sectionGap),
        const _MoonsSection(),
      ],
    );

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool wide = constraints.maxWidth >= 900;
        return SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: wide
              ? Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Expanded(child: networksColumn),
                    const SizedBox(width: 48),
                    Expanded(child: statusColumn),
                  ],
                )
              : Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    networksColumn,
                    const SizedBox(height: _sectionGap),
                    statusColumn,
                  ],
                ),
        );
      },
    );
  }
}

class _LaunchAgentStatus extends StatelessWidget {
  const _LaunchAgentStatus({
    required this.registration,
    required this.unavailableReason,
  });

  final ServiceRegistrationState registration;
  final String? unavailableReason;

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );
    final error = registration.error;
    final snapshot = registration.snapshot;

    // Not installed is said by the Install at login button, and a check in
    // progress is not worth a line.
    final String? message;
    if (unavailableReason != null) {
      message = unavailableReason!;
    } else if (registration.loading ||
        snapshot == null ||
        !snapshot.installed) {
      message = null;
    } else if (snapshot.loaded) {
      message = 'Login service is installed and loaded.';
    } else {
      message = 'Login service is installed but not loaded.';
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (message != null) Text(message, style: muted),
        if (snapshot?.installed ?? false) ...<Widget>[
          const SizedBox(height: 4),
          Text(snapshot!.plistPath, style: theme.typography.code),
        ],
        if (error != null) ...<Widget>[
          const SizedBox(height: 8),
          MAlert(variant: MAlertVariant.destructive, message: error),
        ],
      ],
    );
  }
}

class _EmbeddedNodeSection extends ConsumerWidget {
  const _EmbeddedNodeSection();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final visible = ref.watch(
      embeddedRuntimeLifecycleProvider.select(
        (lifecycle) =>
            lifecycle.isRunning ||
            lifecycle.error != null ||
            lifecycle.starting ||
            lifecycle.stopping,
      ),
    );
    if (!visible) return const SizedBox.shrink();

    return const Padding(
      padding: EdgeInsets.only(top: _sectionGap),
      child: _EmbeddedRuntimePanel(section: true),
    );
  }
}

class _EmbeddedRuntimePanel extends ConsumerWidget {
  const _EmbeddedRuntimePanel({this.section = false});

  /// Whether this is a section of the dashboard, with a heading like its
  /// neighbours, or a part of the not-running view under that view's heading.
  final bool section;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final lifecycle = ref.watch(embeddedRuntimeLifecycleProvider);
    final virtualNetworkSupport = ref.watch(
      embeddedVirtualNetworkSupportProvider,
    );
    final controller = ref.read(embeddedRuntimeLifecycleProvider.notifier);
    final runtime = lifecycle.runtime;
    final unavailableReason = controller.unavailableReason();
    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Embedded node',
          titleStyle: section ? null : theme.typography.title,
          // Stopped is the default, and the Start button says so.
          description: runtime == null
              ? null
              : 'Listening on '
                    '${runtime.config.udpHost}:${runtime.config.udpPort}.',
          status: runtime == null
              ? null
              : Text(runtime.addressHex, style: theme.typography.code),
        ),
        const SizedBox(height: 8),
        Text(
          controller.preview(config: runtime?.config),
          style: theme.typography.code,
        ),
        _VirtualNetworkSupportStatus(support: virtualNetworkSupport),
        if (unavailableReason != null) ...<Widget>[
          const SizedBox(height: 8),
          Text(unavailableReason, style: muted),
        ],
        if (lifecycle.error != null) ...<Widget>[
          const SizedBox(height: 8),
          MAlert(variant: MAlertVariant.destructive, message: lifecycle.error!),
        ],
        const SizedBox(height: 16),
        MActionRow(
          children: <Widget>[
            // One button: the one that applies to the node's state.
            if (runtime == null)
              MButton(
                size: MButtonSize.sm,
                onPressed: lifecycle.starting || unavailableReason != null
                    ? null
                    : () => ref
                          .read(embeddedRuntimeLifecycleProvider.notifier)
                          .start(),
                child: Text(
                  lifecycle.starting ? 'Starting...' : 'Start embedded node',
                ),
              )
            else
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: lifecycle.canStop
                    ? () => ref
                          .read(embeddedRuntimeLifecycleProvider.notifier)
                          .stop()
                    : null,
                child: Text(
                  lifecycle.stopping ? 'Stopping...' : 'Stop embedded node',
                ),
              ),
          ],
        ),
      ],
    );
  }
}

/// Says when the platform cannot give the node a VPN/TUN device, which is
/// the exception: where it can, nothing is shown.
class _VirtualNetworkSupportStatus extends StatelessWidget {
  const _VirtualNetworkSupportStatus({required this.support});

  final AsyncValue<EmbeddedVirtualNetworkSupport> support;

  @override
  Widget build(BuildContext context) {
    final (String value, String description)? problem = switch (support) {
      AsyncData<EmbeddedVirtualNetworkSupport>(:final value)
          when !value.isSupported =>
        (
          'Unavailable',
          'The node can join networks, but other apps on this device cannot '
              'use them.',
        ),
      AsyncError<EmbeddedVirtualNetworkSupport>() => (
        'Could not check',
        'Restart ManyTier to check again.',
      ),
      _ => null,
    };
    if (problem == null) return const SizedBox.shrink();

    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: MPropertyRow(
        label: 'VPN/TUN device',
        value: Text(problem.$1),
        description: problem.$2,
      ),
    );
  }
}

class _ManagedServiceSection extends ConsumerWidget {
  const _ManagedServiceSection();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final lifecycle = ref.watch(serviceLifecycleProvider);
    final service = lifecycle.startedService;
    if (service == null) return const SizedBox.shrink();

    final theme = MTheme.of(context);
    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Padding(
      padding: const EdgeInsets.only(top: _sectionGap),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          MSectionHeader(
            title: 'Managed service',
            description: service.command,
            descriptionStyle: theme.typography.code,
            status: Text('PID ${service.pid}', style: muted),
          ),
          if (lifecycle.error != null) ...<Widget>[
            const SizedBox(height: 8),
            MAlert(
              variant: MAlertVariant.destructive,
              message: lifecycle.error!,
            ),
          ],
          const SizedBox(height: 16),
          MActionRow(
            children: <Widget>[
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: lifecycle.canStop
                    ? () async {
                        await ref
                            .read(serviceLifecycleProvider.notifier)
                            .stop();
                        if (!context.mounted) return;
                        await ref
                            .read(daemonConnectionProvider.notifier)
                            .refresh();
                      }
                    : null,
                child: Text(
                  lifecycle.stopping ? 'Stopping...' : 'Stop service',
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _LoginServiceSection extends HookConsumerWidget {
  const _LoginServiceSection();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final settings = ref.watch(connectionSettingsProvider);
    final registration = ref.watch(serviceRegistrationProvider);
    final snapshot = registration.snapshot;
    useEffect(() {
      Future<void>.microtask(
        () => ref.read(serviceRegistrationProvider.notifier).refresh(settings),
      );
      return null;
    }, <Object?>[settings.id, settings.host, settings.port]);

    if (snapshot == null || !snapshot.installed) {
      return const SizedBox.shrink();
    }

    final theme = MTheme.of(context);
    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Padding(
      padding: const EdgeInsets.only(top: _sectionGap),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  'Login service',
                  style: theme.typography.headlineSmall,
                ),
              ),
              // Loaded is the normal state of an installed login service.
              if (!snapshot.loaded)
                const MBadge(
                  variant: MBadgeVariant.secondary,
                  child: Text('Not loaded'),
                ),
            ],
          ),
          const SizedBox(height: 8),
          Text(snapshot.plistPath, style: theme.typography.code),
          if (snapshot.command != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(snapshot.command!, style: theme.typography.code),
          ],
          if (registration.error != null) ...<Widget>[
            const SizedBox(height: 8),
            MAlert(
              variant: MAlertVariant.destructive,
              message: registration.error!,
            ),
          ] else ...<Widget>[
            const SizedBox(height: 8),
            Text('Starts the service when you log in.', style: muted),
          ],
          const SizedBox(height: 16),
          MActionRow(
            children: <Widget>[
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: registration.busy
                    ? null
                    : () async {
                        await ref
                            .read(serviceRegistrationProvider.notifier)
                            .uninstall();
                        if (!context.mounted) return;
                        await ref
                            .read(daemonConnectionProvider.notifier)
                            .refresh();
                      },
                child: Text(
                  registration.uninstalling
                      ? 'Removing...'
                      : 'Remove login service',
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

const String _offlineText =
    'Offline. No root server is answering, so this node cannot find new '
    'peers or get network settings.';

class _StatusSection extends StatelessWidget {
  const _StatusSection({required this.status});

  final ManyTierStatus status;

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Status',
          // Online is the normal state and says nothing; offline is said
          // once, in words, with what it means.
          description: status.online ? null : _offlineText,
          descriptionStyle: theme.typography.bodySmall.copyWith(
            color: theme.colors.foreground,
          ),
        ),
        const SizedBox(height: 16),
        _kv(theme, 'Node address', status.address, code: true),
        const SizedBox(height: 8),
        _kv(theme, 'Version', status.version),
      ],
    );
  }

  Widget _kv(MThemeData theme, String key, String value, {bool code = false}) {
    return MPropertyRow(
      layout: MPropertyRowLayout.inline,
      label: key,
      valueStyle: code ? theme.typography.code : null,
      value: Text(
        value,
        overflow: TextOverflow.ellipsis,
        textAlign: TextAlign.right,
      ),
    );
  }
}

class _NetworksSection extends StatelessWidget {
  const _NetworksSection({required this.networks});

  final List<ManyTierNetwork> networks;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const MSectionHeader(title: 'Networks'),
        const SizedBox(height: 12),
        if (networks.isEmpty)
          // The join form sits right below, so no hint points at it.
          const MEmptyState(
            title: 'No networks joined yet',
            alignment: MEmptyStateAlignment.start,
          )
        else
          for (int i = 0; i < networks.length; i++) ...<Widget>[
            if (i > 0) const MDivider(),
            _NetworkRow(network: networks[i]),
          ],
      ],
    );
  }
}

class _NetworkRow extends HookConsumerWidget {
  const _NetworkRow({required this.network});

  final ManyTierNetwork network;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final leaving = useState(false);
    final error = useState<String?>(null);
    final bool hasName = network.name.isNotEmpty;

    Future<void> leave() async {
      final confirmed = await showMConfirmDialog(
        context,
        title: 'Leave ${_named(network.name, network.id)}?',
        message:
            'This node stops using the network and gives up its address on '
            'it. You can join again with the network ID.',
        content: _ConfirmId(name: network.name, id: network.id),
        confirmLabel: 'Leave',
        confirmVariant: MButtonVariant.destructive,
      );
      if (!confirmed || !context.mounted) return;

      leaving.value = true;
      error.value = null;
      try {
        await ref.read(manyTierClientProvider).leaveNetwork(network.id);
        if (!context.mounted) return;
        await ref.read(daemonConnectionProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot(
            'leave ${_named(network.name, network.id)}',
            e,
          );
        }
      } finally {
        if (context.mounted) leaving.value = false;
      }
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                // A network without a name is known by its ID.
                child: Text(
                  hasName ? network.name : network.id,
                  style: hasName
                      ? theme.typography.body
                      : theme.typography.code,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              // OK is the normal state; only the others are worth a badge.
              if (network.status != 'OK')
                MBadge(
                  variant: MBadgeVariant.secondary,
                  child: Text(_sentenceCase(network.status)),
                ),
            ],
          ),
          if (hasName) ...<Widget>[
            const SizedBox(height: 8),
            Text(network.id, style: theme.typography.code),
          ],
          if (network.assignedAddresses.isNotEmpty) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              network.assignedAddresses.join('  '),
              style: theme.typography.bodySmall.copyWith(
                color: theme.colors.mutedForeground,
              ),
            ),
          ],
          if (error.value != null) ...<Widget>[
            const SizedBox(height: 8),
            MAlert(variant: MAlertVariant.destructive, message: error.value!),
          ],
          const SizedBox(height: 16),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: <Widget>[
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: leaving.value ? null : leave,
                child: Text(leaving.value ? 'Leaving...' : 'Leave'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// How a confirmation's title names a network or member: its name in
/// quotes, or its ID when it has no name.
String _named(String name, String id) => name.isEmpty ? id : "'$name'";

/// The ID under a confirmation whose title gives the name; nothing when the
/// title already gives the ID.
class _ConfirmId extends StatelessWidget {
  const _ConfirmId({required this.name, required this.id});

  final String name;
  final String id;

  @override
  Widget build(BuildContext context) {
    if (name.isEmpty) return const SizedBox.shrink();
    return Text(id, style: MTheme.of(context).typography.code);
  }
}

/// What to show for a failed request: the service's own words, without the
/// exception type in front or the JSON around them.
/// "Could not `what`." followed by what the service said, or what to try.
String _couldNot(String what, Object error) {
  final String detail = _errorDetail(error);
  return detail.isEmpty ? 'Could not $what.' : 'Could not $what. $detail';
}

/// What the service said about a failed request, as a sentence, or what to
/// try. Exception text never reaches the screen.
String _errorDetail(Object error) {
  switch (error) {
    case ServiceUnreachable():
      return 'Check that the service is running, then try again.';
    case Unauthorized():
      return 'The service refused the auth token.';
    case ApiError(:final String message):
      String text = message;
      try {
        final Object? body = jsonDecode(message);
        if (body is Map && body['message'] is String) {
          text = body['message'] as String;
        }
      } on FormatException {
        // Not JSON: the body is the message.
      }
      text = text.trim();
      if (text.isEmpty || text == 'request failed') return '';
      text = '${text[0].toUpperCase()}${text.substring(1)}';
      return RegExp(r'[.!?]$').hasMatch(text) ? text : '$text.';
    default:
      return '';
  }
}

/// Whether listing controller networks failed because the node has no
/// controller.
bool _controllerIsOff(Object error) => error is ApiError && error.status == 404;

/// The service reports network statuses and peer roles as constants such
/// as `ACCESS_DENIED` or `LEAF`; this is the same words in sentence case.
String _sentenceCase(String constant) {
  final String words = constant.replaceAll('_', ' ').trim().toLowerCase();
  if (words.isEmpty) return constant;
  return '${words[0].toUpperCase()}${words.substring(1)}';
}

class _JoinForm extends HookConsumerWidget {
  const _JoinForm();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final controller = useMController<String>('');
    final networkId = useState('');
    final joining = useState(false);
    final error = useState<String?>(null);
    final networkFocus = useFocusNode();

    final bool valid = networkIdPattern.hasMatch(networkId.value.trim());
    final bool invalid = networkId.value.trim().isNotEmpty && !valid;

    Future<void> join() async {
      joining.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .joinNetwork(networkId.value.trim());
        if (!context.mounted) return;
        await ref.read(daemonConnectionProvider.notifier).refresh();
        if (!context.mounted) return;
        controller.value = '';
        networkId.value = '';
      } on ManyTierException catch (e) {
        if (context.mounted) error.value = _couldNot('join the network', e);
      } finally {
        if (context.mounted) joining.value = false;
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Join a network',
          titleStyle: MTheme.of(context).typography.title,
        ),
        const SizedBox(height: 16),
        MField(
          label: 'Network ID',
          focusNode: networkFocus,
          errorText: invalid ? 'Enter a 16-digit network ID.' : null,
          child: MTextField(
            focusNode: networkFocus,
            controller: controller,
            placeholder: '16-digit network ID',
            semanticLabel: 'Network ID',
            error: invalid,
            onChanged: (value) => networkId.value = value,
            onSubmitted: (_) {
              if (valid && !joining.value) join();
            },
          ),
        ),
        if (error.value != null) ...<Widget>[
          const SizedBox(height: 8),
          MAlert(variant: MAlertVariant.destructive, message: error.value!),
        ],
        const SizedBox(height: 16),
        MButton(
          onPressed: valid && !joining.value ? join : null,
          child: Text(joining.value ? 'Joining...' : 'Join'),
        ),
      ],
    );
  }
}

class _PeersSection extends StatelessWidget {
  const _PeersSection({required this.peers});

  final List<ManyTierPeer> peers;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const MSectionHeader(title: 'Peers'),
        const SizedBox(height: 12),
        if (peers.isEmpty)
          const MEmptyState(
            title: 'No peers yet',
            description:
                'Peers show up once this node reaches a root or joins a '
                'network.',
            alignment: MEmptyStateAlignment.start,
          )
        else
          for (int i = 0; i < peers.length; i++) ...<Widget>[
            if (i > 0) const MDivider(),
            _PeerRow(peer: peers[i]),
          ],
      ],
    );
  }
}

class _PeerRow extends StatelessWidget {
  const _PeerRow({required this.peer});

  final ManyTierPeer peer;

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Row(
        children: <Widget>[
          Expanded(child: Text(peer.address, style: theme.typography.code)),
          Text(_sentenceCase(peer.role), style: muted),
          const SizedBox(width: 12),
          SizedBox(
            width: 72,
            child: Text(
              peer.latency < 0 ? '- ms' : '${peer.latency} ms',
              style: muted,
              textAlign: TextAlign.right,
            ),
          ),
          const SizedBox(width: 12),
          SizedBox(
            width: 72,
            child: Text(
              '${peer.paths.length} path${peer.paths.length == 1 ? '' : 's'}',
              style: muted,
              textAlign: TextAlign.right,
            ),
          ),
        ],
      ),
    );
  }
}

class _ControllerSection extends HookConsumerWidget {
  const _ControllerSection({required this.nodeAddress});

  /// This node's address; the networks it hosts start with it.
  final String nodeAddress;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final controllerNetworks = ref.watch(controllerNetworksProvider);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Controller',
          actions: <Widget>[
            MButton(
              variant: MButtonVariant.ghost,
              size: MButtonSize.sm,
              onPressed: () =>
                  ref.read(controllerNetworksProvider.notifier).refresh(),
              semanticLabel: 'Refresh controller networks',
              child: const Text('Refresh'),
            ),
          ],
        ),
        const SizedBox(height: 12),
        switch (controllerNetworks) {
          AsyncData<List<ControllerNetworkDetail>>(:final value) =>
            value.isEmpty
                ? Text(
                    'No controller networks yet.',
                    style: theme.typography.bodySmall.copyWith(
                      color: theme.colors.mutedForeground,
                    ),
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      for (int i = 0; i < value.length; i++) ...<Widget>[
                        if (i > 0) const MDivider(),
                        _ControllerNetworkEntry(
                          key: ValueKey<String>(value[i].network.id),
                          detail: value[i],
                        ),
                      ],
                    ],
                  ),
          // A node that does not run a controller answers 404. That is an
          // ordinary node, not a failure, and it cannot create networks.
          AsyncError<List<ControllerNetworkDetail>>(:final error)
              when _controllerIsOff(error) =>
            Text(
              'Controller mode is off on this node. Start its service with '
              '--controller-mode to host networks.',
              style: theme.typography.bodySmall.copyWith(
                color: theme.colors.mutedForeground,
              ),
            ),
          AsyncError<List<ControllerNetworkDetail>>(:final error) => MAlert(
            variant: MAlertVariant.destructive,
            message: _couldNot('load the controller networks', error),
          ),
          _ => const MLoadingState(
            message: 'Loading controller networks',
            alignment: MLoadingStateAlignment.start,
          ),
        },
        if (!(controllerNetworks.hasError &&
            _controllerIsOff(controllerNetworks.error!))) ...<Widget>[
          const SizedBox(height: 24),
          _CreateControllerNetworkForm(nodeAddress: nodeAddress),
        ],
      ],
    );
  }
}

/// A network this node controls, with its members below it, laid out like
/// the joined networks' rows.
class _ControllerNetworkEntry extends HookConsumerWidget {
  const _ControllerNetworkEntry({super.key, required this.detail});

  final ControllerNetworkDetail detail;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final deleting = useState(false);
    final editing = useState(false);
    final error = useState<String?>(null);
    final network = detail.network;
    final bool hasName = network.name.isNotEmpty;

    Future<void> edit() async {
      final ControllerNetworkUpdate? update =
          await showMDialog<ControllerNetworkUpdate>(
            context,
            builder: (BuildContext ctx) {
              return _EditControllerNetworkDialog(network: network);
            },
          );
      if (update == null || !context.mounted) return;

      editing.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .updateControllerNetwork(network.id, update);
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot(
            'save ${_named(network.name, network.id)}',
            e,
          );
        }
      } finally {
        if (context.mounted) editing.value = false;
      }
    }

    Future<void> delete() async {
      final confirmed = await showMConfirmDialog(
        context,
        title: 'Delete ${_named(network.name, network.id)}?',
        message:
            'Its settings and members are removed and every member loses '
            'access. This cannot be undone.',
        content: _ConfirmId(name: network.name, id: network.id),
        confirmLabel: 'Delete',
        confirmVariant: MButtonVariant.destructive,
      );
      if (!confirmed || !context.mounted) return;

      deleting.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .deleteControllerNetwork(network.id);
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot(
            'delete ${_named(network.name, network.id)}',
            e,
          );
        }
      } finally {
        if (context.mounted) deleting.value = false;
      }
    }

    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                // A network without a name is known by its ID.
                child: Text(
                  hasName ? network.name : network.id,
                  style: hasName
                      ? theme.typography.body
                      : theme.typography.code,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              // Private is the normal state; a network anyone can join
              // is the one to point out.
              if (!network.private)
                const MBadge(
                  variant: MBadgeVariant.outline,
                  child: Text('Public'),
                ),
            ],
          ),
          if (hasName) ...<Widget>[
            const SizedBox(height: 8),
            Text(network.id, style: theme.typography.code),
          ],
          const SizedBox(height: 8),
          Wrap(
            spacing: 12,
            runSpacing: 4,
            children: <Widget>[
              Text('MTU ${network.mtu}', style: muted),
              Text('Multicast ${network.multicastLimit}', style: muted),
              Text(
                '${detail.members.length} member${detail.members.length == 1 ? '' : 's'}',
                style: muted,
              ),
            ],
          ),
          if (network.ipAssignmentPools.isNotEmpty) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              network.ipAssignmentPools.map(_formatPool).join('  '),
              style: muted,
            ),
          ],
          if (network.routes.isNotEmpty) ...<Widget>[
            const SizedBox(height: 4),
            Text(network.routes.map(_formatRoute).join('  '), style: muted),
          ],
          if (error.value != null) ...<Widget>[
            const SizedBox(height: 8),
            MAlert(variant: MAlertVariant.destructive, message: error.value!),
          ],
          const SizedBox(height: 16),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: <Widget>[
              MButton(
                variant: MButtonVariant.outline,
                size: MButtonSize.sm,
                onPressed: editing.value ? null : edit,
                child: Text(editing.value ? 'Saving...' : 'Edit'),
              ),
              const SizedBox(width: 8),
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: deleting.value ? null : delete,
                child: Text(deleting.value ? 'Deleting...' : 'Delete'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          // The members belong to the network above, so they sit indented
          // under it.
          Padding(
            padding: const EdgeInsetsDirectional.only(start: 24),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  'Members',
                  style: theme.typography.bodySmall.copyWith(
                    color: theme.colors.mutedForeground,
                  ),
                ),
                if (detail.members.isEmpty) ...<Widget>[
                  const SizedBox(height: 8),
                  const MEmptyState(
                    title: 'No members yet',
                    description:
                        'A node that joins with the network ID shows up here.',
                    alignment: MEmptyStateAlignment.start,
                  ),
                ] else
                  for (int i = 0; i < detail.members.length; i++) ...<Widget>[
                    if (i > 0) const MDivider(),
                    _ControllerMemberRow(
                      key: ValueKey<String>(detail.members[i].id),
                      network: network,
                      member: detail.members[i],
                    ),
                  ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _EditControllerNetworkDialog extends HookWidget {
  const _EditControllerNetworkDialog({required this.network});

  final ControllerNetwork network;

  @override
  Widget build(BuildContext context) {
    final nameController = useMController<String>(network.name);
    final mtuController = useMController<String>(network.mtu.toString());
    final multicastController = useMController<String>(
      network.multicastLimit.toString(),
    );
    final name = useState(network.name);
    final mtu = useState(network.mtu.toString());
    final multicast = useState(network.multicastLimit.toString());
    final isPrivate = useState(network.private);
    final broadcast = useState(network.enableBroadcast);
    final nameFocus = useFocusNode();
    final String initialPools = network.ipAssignmentPools
        .map(_formatPool)
        .join('\n');
    final String initialRoutes = network.routes.map(_formatRoute).join('\n');
    final poolsController = useMController<String>(initialPools);
    final routesController = useMController<String>(initialRoutes);
    final pools = useState(initialPools);
    final routes = useState(initialRoutes);
    final poolsFocus = useFocusNode();
    final routesFocus = useFocusNode();

    final int? parsedMtu = int.tryParse(mtu.value.trim());
    final int? parsedMulticast = int.tryParse(multicast.value.trim());
    final List<ControllerIpPool>? parsedPools = _parsePools(pools.value);
    final List<ControllerRoute>? parsedRoutes = _parseRoutes(routes.value);
    final bool valid =
        parsedMtu != null &&
        _validMtu(parsedMtu) &&
        parsedMulticast != null &&
        parsedPools != null &&
        parsedRoutes != null;

    return MDialogContent(
      title: 'Edit controller network',
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          MField(
            label: 'Name',
            focusNode: nameFocus,
            child: MTextField(
              focusNode: nameFocus,
              controller: nameController,
              placeholder: 'Network name',
              semanticLabel: 'Controller network name',
              onChanged: (value) => name.value = value,
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              Expanded(
                child: _DialogNumberField(
                  label: 'MTU',
                  controller: mtuController,
                  value: mtu,
                  invalid: parsedMtu == null || !_validMtu(parsedMtu),
                  errorText: 'Enter $_minMtu to $_maxMtu.',
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _DialogNumberField(
                  label: 'Multicast limit',
                  controller: multicastController,
                  value: multicast,
                  invalid: parsedMulticast == null,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          MField(
            label: 'Address pools',
            description:
                'New members get an address from these ranges. One range '
                'per line.',
            focusNode: poolsFocus,
            errorText: parsedPools == null
                ? 'Enter each range as two IPv4 addresses, like '
                      '10.147.17.10-10.147.17.250.'
                : null,
            child: MTextField(
              focusNode: poolsFocus,
              controller: poolsController,
              placeholder: '10.147.17.10-10.147.17.250',
              semanticLabel: 'Address pools',
              error: parsedPools == null,
              minLines: 2,
              maxLines: 4,
              onChanged: (value) => pools.value = value,
            ),
          ),
          const SizedBox(height: 12),
          MField(
            label: 'Routes',
            description:
                'Networks that members reach through this one, one per line. '
                'Add "via" and a gateway to route through a member.',
            focusNode: routesFocus,
            errorText: parsedRoutes == null
                ? 'Enter each route as an address with a prefix, like '
                      '10.147.17.0/24.'
                : null,
            child: MTextField(
              focusNode: routesFocus,
              controller: routesController,
              placeholder: '10.147.17.0/24',
              semanticLabel: 'Routes',
              error: parsedRoutes == null,
              minLines: 2,
              maxLines: 4,
              onChanged: (value) => routes.value = value,
            ),
          ),
          const SizedBox(height: 16),
          _SwitchRow(
            label: 'Private network',
            value: isPrivate.value,
            semanticLabel: 'Private network',
            onChanged: (value) => isPrivate.value = value,
          ),
          const SizedBox(height: 12),
          _SwitchRow(
            label: 'Broadcast',
            value: broadcast.value,
            semanticLabel: 'Broadcast',
            onChanged: (value) => broadcast.value = value,
          ),
        ],
      ),
      actions: <Widget>[
        MButton(
          variant: MButtonVariant.ghost,
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        MButton(
          onPressed: !valid
              ? null
              : () => Navigator.of(context).pop(
                  ControllerNetworkUpdate(
                    name: name.value.trim(),
                    private: isPrivate.value,
                    mtu: parsedMtu,
                    multicastLimit: parsedMulticast,
                    enableBroadcast: broadcast.value,
                    ipAssignmentPools: parsedPools,
                    routes: parsedRoutes,
                  ),
                ),
          child: const Text('Save'),
        ),
      ],
    );
  }
}

/// The MTUs the service accepts (ZeroTier One's ZT_MIN_MTU and ZT_MAX_MTU).
const int _minMtu = 1280;
const int _maxMtu = 10000;

bool _validMtu(int mtu) => mtu >= _minMtu && mtu <= _maxMtu;

class _DialogNumberField extends HookWidget {
  const _DialogNumberField({
    required this.label,
    required this.controller,
    required this.value,
    required this.invalid,
    this.errorText = 'Enter a valid number.',
  });

  final String label;
  final MController<String> controller;
  final ValueNotifier<String> value;
  final bool invalid;
  final String errorText;

  @override
  Widget build(BuildContext context) {
    final focusNode = useFocusNode();
    final bool fieldInvalid = value.value.trim().isNotEmpty && invalid;

    return MField(
      label: label,
      focusNode: focusNode,
      errorText: fieldInvalid ? errorText : null,
      child: MTextField(
        focusNode: focusNode,
        controller: controller,
        placeholder: label,
        semanticLabel: label,
        keyboardType: TextInputType.number,
        error: fieldInvalid,
        onChanged: (next) => value.value = next,
      ),
    );
  }
}

class _SwitchRow extends StatelessWidget {
  const _SwitchRow({
    required this.label,
    required this.value,
    required this.semanticLabel,
    required this.onChanged,
  });

  final String label;
  final bool value;
  final String semanticLabel;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    return Row(
      children: <Widget>[
        Expanded(child: Text(label, style: theme.typography.bodySmall)),
        MSwitch(
          initialValue: value,
          semanticLabel: semanticLabel,
          onChanged: onChanged,
        ),
      ],
    );
  }
}

class _ControllerMemberRow extends HookConsumerWidget {
  const _ControllerMemberRow({
    super.key,
    required this.network,
    required this.member,
  });

  final ControllerNetwork network;
  final ControllerMember member;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final saving = useState(false);
    final error = useState<String?>(null);

    Future<void> toggleAuthorized() async {
      saving.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .updateControllerMember(
              network.id,
              member.id,
              ControllerMemberUpdate(authorized: !member.authorized),
            );
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot(
            member.authorized
                ? 'deauthorize ${_named(member.name, member.id)}'
                : 'authorize ${_named(member.name, member.id)}',
            e,
          );
        }
      } finally {
        if (context.mounted) saving.value = false;
      }
    }

    Future<void> edit() async {
      final ControllerMemberUpdate? update =
          await showMDialog<ControllerMemberUpdate>(
            context,
            builder: (BuildContext ctx) {
              return _EditMemberDialog(member: member);
            },
          );
      if (update == null || !context.mounted) return;

      saving.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .updateControllerMember(network.id, member.id, update);
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot('save ${_named(member.name, member.id)}', e);
        }
      } finally {
        if (context.mounted) saving.value = false;
      }
    }

    Future<void> delete() async {
      final confirmed = await showMConfirmDialog(
        context,
        title: 'Delete ${_named(member.name, member.id)}?',
        message:
            'The member loses access and its addresses are freed. If the node '
            'asks to join again, it comes back as a new request.',
        content: _ConfirmId(name: member.name, id: member.id),
        confirmLabel: 'Delete',
        confirmVariant: MButtonVariant.destructive,
      );
      if (!confirmed || !context.mounted) return;

      saving.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .deleteControllerMember(network.id, member.id);
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) {
          error.value = _couldNot(
            'delete ${_named(member.name, member.id)}',
            e,
          );
        }
      } finally {
        if (context.mounted) saving.value = false;
      }
    }

    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    // A member without a name is known by its address.
                    if (member.name.isNotEmpty) ...<Widget>[
                      Text(
                        member.name,
                        style: theme.typography.bodySmall,
                        overflow: TextOverflow.ellipsis,
                      ),
                      const SizedBox(height: 2),
                    ],
                    Text(member.id, style: theme.typography.code),
                  ],
                ),
              ),
              // An authorized member is the normal state, and its
              // Deauthorize button says so; one waiting is pointed out.
              if (!member.authorized)
                const MBadge(
                  variant: MBadgeVariant.outline,
                  child: Text('Pending'),
                ),
            ],
          ),
          if (member.ipAssignments.isNotEmpty) ...<Widget>[
            const SizedBox(height: 6),
            Text(member.ipAssignments.join('  '), style: muted),
          ],
          if (error.value != null) ...<Widget>[
            const SizedBox(height: 6),
            MAlert(variant: MAlertVariant.destructive, message: error.value!),
          ],
          const SizedBox(height: 10),
          MActionRow(
            children: <Widget>[
              MButton(
                variant: MButtonVariant.outline,
                size: MButtonSize.sm,
                onPressed: saving.value ? null : edit,
                child: const Text('Edit'),
              ),
              MButton(
                variant: member.authorized
                    ? MButtonVariant.outline
                    : MButtonVariant.primary,
                size: MButtonSize.sm,
                onPressed: saving.value ? null : toggleAuthorized,
                child: Text(member.authorized ? 'Deauthorize' : 'Authorize'),
              ),
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: saving.value ? null : delete,
                child: const Text('Delete'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// Edits a member's name and fixed addresses.
class _EditMemberDialog extends HookWidget {
  const _EditMemberDialog({required this.member});

  final ControllerMember member;

  @override
  Widget build(BuildContext context) {
    final theme = MTheme.of(context);
    final nameController = useMController<String>(member.name);
    final name = useState(member.name);
    final ipController = useMController<String>(
      member.ipAssignments.join('\n'),
    );
    final value = useState(member.ipAssignments.join('\n'));
    final nameFocus = useFocusNode();
    final ipFocus = useFocusNode();
    final List<String> ips = _parseIpList(value.value);
    final bool ipsValid = ips.every(_isAddressWithPrefix);

    return MDialogContent(
      title: 'Edit member',
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(member.id, style: theme.typography.code),
          const SizedBox(height: 16),
          MField(
            label: 'Name',
            focusNode: nameFocus,
            child: MTextField(
              focusNode: nameFocus,
              controller: nameController,
              placeholder: 'Member name',
              semanticLabel: 'Member name',
              onChanged: (next) => name.value = next,
            ),
          ),
          const SizedBox(height: 12),
          MField(
            label: 'Addresses',
            description:
                'Fixed addresses with their prefix, one per line. Leave empty '
                'to get one from the address pools.',
            focusNode: ipFocus,
            errorText: ipsValid
                ? null
                : 'Enter each address with its prefix, like 10.147.17.5/24.',
            child: MTextField(
              focusNode: ipFocus,
              controller: ipController,
              placeholder: '10.147.17.5/24',
              semanticLabel: 'Addresses',
              error: !ipsValid,
              minLines: 3,
              maxLines: 5,
              onChanged: (next) => value.value = next,
            ),
          ),
        ],
      ),
      actions: <Widget>[
        MButton(
          variant: MButtonVariant.ghost,
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        MButton(
          onPressed: ipsValid
              ? () => Navigator.of(context).pop(
                  ControllerMemberUpdate(
                    name: name.value.trim(),
                    ipAssignments: ips,
                  ),
                )
              : null,
          child: const Text('Save'),
        ),
      ],
    );
  }
}

/// Creates a network hosted by this node. A controller can only create
/// networks whose IDs start with its own address, so the address is not
/// asked for.
class _CreateControllerNetworkForm extends HookConsumerWidget {
  const _CreateControllerNetworkForm({required this.nodeAddress});

  final String nodeAddress;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final nameController = useMController<String>('');
    final name = useState('');
    final creating = useState(false);
    final error = useState<String?>(null);
    final nameFocus = useFocusNode();
    final bool canCreate = name.value.trim().isNotEmpty && !creating.value;

    Future<void> create() async {
      creating.value = true;
      error.value = null;
      try {
        await ref
            .read(manyTierClientProvider)
            .createControllerNetwork(
              nodeAddress,
              update: ControllerNetworkUpdate(
                name: name.value.trim(),
                private: true,
              ),
            );
        if (!context.mounted) return;
        await ref.read(controllerNetworksProvider.notifier).refresh();
        if (!context.mounted) return;
        nameController.value = '';
        name.value = '';
      } on ManyTierException catch (e) {
        if (context.mounted) error.value = _couldNot('create the network', e);
      } finally {
        if (context.mounted) creating.value = false;
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text('Create controller network', style: theme.typography.title),
        const SizedBox(height: 16),
        MField(
          label: 'Name',
          focusNode: nameFocus,
          child: MTextField(
            focusNode: nameFocus,
            controller: nameController,
            placeholder: 'Network name',
            semanticLabel: 'New controller network name',
            onChanged: (value) => name.value = value,
            onSubmitted: (_) {
              if (canCreate) create();
            },
          ),
        ),
        if (error.value != null) ...<Widget>[
          const SizedBox(height: 8),
          MAlert(variant: MAlertVariant.destructive, message: error.value!),
        ],
        const SizedBox(height: 16),
        MButton(
          onPressed: canCreate ? create : null,
          child: Text(creating.value ? 'Creating...' : 'Create'),
        ),
      ],
    );
  }
}

String _formatPool(ControllerIpPool pool) =>
    '${pool.ipRangeStart}-${pool.ipRangeEnd}';

String _formatRoute(ControllerRoute route) =>
    route.via == null ? route.target : '${route.target} via ${route.via}';

List<int>? _ipv4(String text) {
  try {
    return Uri.parseIPv4Address(text);
  } on FormatException {
    return null;
  }
}

bool _isIpAddress(String text) {
  if (_ipv4(text) != null) return true;
  if (!text.contains(':')) return false;
  try {
    Uri.parseIPv6Address(text);
    return true;
  } on FormatException {
    return false;
  }
}

Iterable<String> _lines(String text) => text
    .split('\n')
    .map((String line) => line.trim())
    .where((String line) => line.isNotEmpty);

/// Address pools typed one per line as `start-end`, or null when a line is
/// not two IPv4 addresses in order.
List<ControllerIpPool>? _parsePools(String text) {
  final List<ControllerIpPool> pools = <ControllerIpPool>[];
  for (final String line in _lines(text)) {
    final List<String> ends = line
        .split('-')
        .map((String part) => part.trim())
        .toList();
    if (ends.length != 2) return null;
    final List<int>? start = _ipv4(ends[0]);
    final List<int>? end = _ipv4(ends[1]);
    if (start == null || end == null) return null;
    int value(List<int> octets) =>
        octets.fold(0, (int sum, int octet) => sum * 256 + octet);
    if (value(start) > value(end)) return null;
    pools.add(ControllerIpPool(ipRangeStart: ends[0], ipRangeEnd: ends[1]));
  }
  return pools;
}

/// Routes typed one per line as `target/prefix` or
/// `target/prefix via gateway`, or null when a line is neither.
List<ControllerRoute>? _parseRoutes(String text) {
  final List<ControllerRoute> routes = <ControllerRoute>[];
  for (final String line in _lines(text)) {
    final List<String> words = line.split(RegExp(r'\s+'));
    if (words.length != 1 && (words.length != 3 || words[1] != 'via')) {
      return null;
    }
    final List<String> target = words[0].split('/');
    if (target.length != 2 || !_isIpAddress(target[0])) return null;
    final int? prefix = int.tryParse(target[1]);
    final int maxPrefix = target[0].contains(':') ? 128 : 32;
    if (prefix == null || prefix < 0 || prefix > maxPrefix) return null;
    if (words.length == 3 && !_isIpAddress(words[2])) return null;
    routes.add(
      ControllerRoute(
        target: words[0],
        via: words.length == 3 ? words[2] : null,
      ),
    );
  }
  return routes;
}

/// An IPv4 or IPv6 address, with an optional prefix length, as a member's
/// fixed address is written.
bool _isAddressWithPrefix(String text) {
  final List<String> parts = text.split('/');
  if (parts.length > 2 || !_isIpAddress(parts[0])) return false;
  if (parts.length == 1) return true;
  final int? prefix = int.tryParse(parts[1]);
  final int maxPrefix = parts[0].contains(':') ? 128 : 32;
  return prefix != null && prefix >= 0 && prefix <= maxPrefix;
}

List<String> _parseIpList(String value) {
  return value
      .split(RegExp(r'[\s,]+'))
      .map((String part) => part.trim())
      .where((String part) => part.isNotEmpty)
      .toList();
}

/// Read-only moon status + orbit/deorbit actions.
///
/// Moon *file generation* stays CLI-side (`manytier moon generate`); this UI
/// only surfaces currently-orbited moons and lets the user orbit an existing
/// moon by ID or deorbit one already in the list.
class _MoonsSection extends HookConsumerWidget {
  const _MoonsSection();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final moons = ref.watch(moonsProvider);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Moons',
          actions: <Widget>[
            MButton(
              variant: MButtonVariant.ghost,
              size: MButtonSize.sm,
              onPressed: () => ref.read(moonsProvider.notifier).refresh(),
              semanticLabel: 'Refresh moons',
              child: const Text('Refresh'),
            ),
          ],
        ),
        const SizedBox(height: 12),
        switch (moons) {
          AsyncData<List<Moon>>(:final value) =>
            value.isEmpty
                ? Text(
                    'Not orbiting any moons.',
                    style: theme.typography.bodySmall.copyWith(
                      color: theme.colors.mutedForeground,
                    ),
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      for (int i = 0; i < value.length; i++) ...<Widget>[
                        if (i > 0) const MDivider(),
                        _MoonRow(moon: value[i]),
                      ],
                    ],
                  ),
          AsyncError<List<Moon>>(:final error) => MAlert(
            variant: MAlertVariant.destructive,
            message: _couldNot('load the moons', error),
          ),
          _ => const MLoadingState(
            message: 'Loading moons',
            alignment: MLoadingStateAlignment.start,
          ),
        },
        const SizedBox(height: 24),
        const _OrbitMoonForm(),
      ],
    );
  }
}

class _MoonRow extends HookConsumerWidget {
  const _MoonRow({required this.moon});

  final Moon moon;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = MTheme.of(context);
    final deorbiting = useState(false);
    final error = useState<String?>(null);

    Future<void> deorbit() async {
      final confirmed = await showMConfirmDialog(
        context,
        title: 'Deorbit ${moon.id}?',
        message:
            'This node stops using the moon as a root. If it is your only '
            'route to other members, they become unreachable. You can orbit '
            'it again with its ID.',
        confirmLabel: 'Deorbit',
        confirmVariant: MButtonVariant.destructive,
      );
      if (!confirmed || !context.mounted) return;

      deorbiting.value = true;
      error.value = null;
      try {
        await ref.read(manyTierClientProvider).deorbitMoon(moon.id);
        if (!context.mounted) return;
        await ref.read(moonsProvider.notifier).refresh();
      } on ManyTierException catch (e) {
        if (context.mounted) error.value = _couldNot('deorbit ${moon.id}', e);
      } finally {
        if (context.mounted) deorbiting.value = false;
      }
    }

    final muted = theme.typography.bodySmall.copyWith(
      color: theme.colors.mutedForeground,
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(child: Text(moon.id, style: theme.typography.code)),
              Text(
                '${moon.roots.length} root${moon.roots.length == 1 ? '' : 's'}',
                style: muted,
              ),
              const SizedBox(width: 12),
              MButton(
                variant: MButtonVariant.destructiveOutline,
                size: MButtonSize.sm,
                onPressed: deorbiting.value ? null : deorbit,
                child: Text(deorbiting.value ? 'Deorbiting...' : 'Deorbit'),
              ),
            ],
          ),
          if (moon.roots.isNotEmpty) ...<Widget>[
            const SizedBox(height: 4),
            Text(
              moon.roots
                  .map(
                    (MoonRoot r) => r.endpoints.isEmpty
                        ? r.address
                        : '${r.address} (${r.endpoints.join(', ')})',
                  )
                  .join('  '),
              style: muted,
            ),
          ],
          if (error.value != null) ...<Widget>[
            const SizedBox(height: 4),
            MAlert(variant: MAlertVariant.destructive, message: error.value!),
          ],
        ],
      ),
    );
  }
}

class _OrbitMoonForm extends HookConsumerWidget {
  const _OrbitMoonForm();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final controller = useMController<String>('');
    final moonId = useState('');
    final orbiting = useState(false);
    final error = useState<String?>(null);
    final moonFocus = useFocusNode();

    final bool valid = networkIdPattern.hasMatch(moonId.value.trim());
    final bool invalid = moonId.value.trim().isNotEmpty && !valid;

    Future<void> orbit() async {
      orbiting.value = true;
      error.value = null;
      try {
        await ref.read(manyTierClientProvider).orbitMoon(moonId.value.trim());
        if (!context.mounted) return;
        await ref.read(moonsProvider.notifier).refresh();
        if (!context.mounted) return;
        controller.value = '';
        moonId.value = '';
      } on ManyTierException catch (e) {
        if (context.mounted) error.value = _couldNot('orbit the moon', e);
      } finally {
        if (context.mounted) orbiting.value = false;
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        MSectionHeader(
          title: 'Orbit a moon',
          titleStyle: MTheme.of(context).typography.title,
        ),
        const SizedBox(height: 16),
        MField(
          label: 'Moon ID',
          focusNode: moonFocus,
          errorText: invalid ? 'Enter a 16-digit moon ID.' : null,
          child: MTextField(
            focusNode: moonFocus,
            controller: controller,
            placeholder: '16-digit moon ID',
            semanticLabel: 'Moon ID',
            error: invalid,
            onChanged: (value) => moonId.value = value,
            onSubmitted: (_) {
              if (valid && !orbiting.value) orbit();
            },
          ),
        ),
        if (error.value != null) ...<Widget>[
          const SizedBox(height: 8),
          MAlert(variant: MAlertVariant.destructive, message: error.value!),
        ],
        const SizedBox(height: 16),
        MButton(
          onPressed: valid && !orbiting.value ? orbit : null,
          child: Text(orbiting.value ? 'Orbiting...' : 'Orbit'),
        ),
      ],
    );
  }
}
