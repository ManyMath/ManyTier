import 'package:flutter/widgets.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:manyui/manyui.dart';
import 'package:manyui_riverpod/manyui_riverpod.dart';

import 'networks/networks_page.dart';
import 'state/connection.dart';
import 'theme.dart';

class ManyTierApp extends ConsumerWidget {
  const ManyTierApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final mode = ref.watchMThemeMode(themeModeProvider);
    // None of these holds widget-visible state -- watching just
    // instantiates them: the loaders restore the saved theme and
    // connections at startup, the last writes connection changes back.
    ref.watch(themeModeLoaderProvider);
    ref.watch(connectionsLoaderProvider);
    ref.watch(connectionsPersistenceProvider);
    return MWidgetsApp(
      title: 'ManyTier',
      theme: manyTierLightTheme(),
      darkTheme: manyTierDarkTheme(),
      themeMode: mode,
      debugShowCheckedModeBanner: false,
      home: const NetworksPage(),
    );
  }
}
