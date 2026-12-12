import 'package:flutter/widgets.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:manyui/manyui.dart';
import 'package:manyui_riverpod/manyui_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

final themeModeProvider = mThemeModeProvider;

const _prefsThemeModeKey = 'manytier.themeMode';

/// Restores the theme chosen with [ThemeToggleButton] once at startup. With
/// nothing saved the console follows the system.
final themeModeLoaderProvider = FutureProvider<void>((ref) async {
  final prefs = await SharedPreferences.getInstance();
  final String? saved = prefs.getString(_prefsThemeModeKey);
  for (final MThemeMode mode in MThemeMode.values) {
    // A press before the load finished wins over the saved choice.
    if (mode.name == saved &&
        ref.read(themeModeProvider) == MThemeMode.system) {
      ref.read(themeModeProvider.notifier).state = mode;
    }
  }
});

/// Switches between the light and dark theme, starting from the one on
/// screen, and keeps the choice across restarts. The icon and the label
/// name the theme a press switches to.
class ThemeToggleButton extends ConsumerWidget {
  const ThemeToggleButton({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final bool dark = switch (ref.watchMThemeMode(themeModeProvider)) {
      MThemeMode.dark => true,
      MThemeMode.light => false,
      MThemeMode.system =>
        MediaQuery.platformBrightnessOf(context) == Brightness.dark,
    };
    return MIconButton(
      icon: dark ? MIconData.sun : MIconData.moon,
      label: dark ? 'Use light theme' : 'Use dark theme',
      onPressed: () async {
        final MThemeMode next = dark ? MThemeMode.light : MThemeMode.dark;
        ref.setMThemeMode(next, themeModeProvider);
        final prefs = await SharedPreferences.getInstance();
        await prefs.setString(_prefsThemeModeKey, next.name);
      },
    );
  }
}

MThemeData manyTierLightTheme() {
  return MThemeData.workbenchLight(primary: const Color(0xFF2E7D32));
}

MThemeData manyTierDarkTheme() {
  return MThemeData.workbenchDark(primary: const Color(0xFF78C87C));
}
