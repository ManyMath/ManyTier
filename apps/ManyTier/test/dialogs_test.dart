import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:manyui/manyui.dart';
import 'package:manytier_app/src/theme.dart';

// The console's dialogs come from manyui. A dialog left open while the
// system switches between light and dark must change with the page.

void main() {
  final MThemeData light = manyTierLightTheme();
  final MThemeData dark = manyTierDarkTheme();

  Color surfaceOf(WidgetTester tester) {
    final DecoratedBox box = tester.widget<DecoratedBox>(
      find
          .descendant(
            of: find.byType(MDialog),
            matching: find.byType(DecoratedBox),
          )
          .first,
    );
    return (box.decoration as BoxDecoration).color!;
  }

  Color dialogBackground(MThemeData theme) => theme.dialog
      .resolve(
        colors: theme.colors,
        typography: theme.typography,
        radius: theme.radius,
      )
      .backgroundColor;

  Future<BuildContext> pumpApp(WidgetTester tester) async {
    late BuildContext home;
    await tester.pumpWidget(
      MWidgetsApp(
        theme: light,
        darkTheme: dark,
        themeMode: MThemeMode.system,
        home: Builder(
          builder: (BuildContext context) {
            home = context;
            return const SizedBox.expand();
          },
        ),
      ),
    );
    return home;
  }

  testWidgets('an open dialog follows a switch to the dark theme', (
    tester,
  ) async {
    tester.platformDispatcher.platformBrightnessTestValue = Brightness.light;
    addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
    final BuildContext home = await pumpApp(tester);

    late MThemeData seen;
    showMDialog<void>(
      home,
      builder: (BuildContext context) {
        seen = MTheme.of(context);
        return const Text('Edit member');
      },
    );
    await tester.pumpAndSettle();
    expect(seen, same(light));
    expect(surfaceOf(tester), dialogBackground(light));

    tester.platformDispatcher.platformBrightnessTestValue = Brightness.dark;
    await tester.pumpAndSettle();
    expect(seen, same(dark));
    expect(surfaceOf(tester), dialogBackground(dark));
  });

  testWidgets('a confirm dialog follows the theme and returns the choice', (
    tester,
  ) async {
    tester.platformDispatcher.platformBrightnessTestValue = Brightness.dark;
    addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
    final BuildContext home = await pumpApp(tester);

    final Future<bool> result = showMConfirmDialog(
      home,
      title: 'Leave home?',
      confirmLabel: 'Leave',
    );
    await tester.pumpAndSettle();
    expect(surfaceOf(tester), dialogBackground(dark));

    tester.platformDispatcher.platformBrightnessTestValue = Brightness.light;
    await tester.pumpAndSettle();
    expect(surfaceOf(tester), dialogBackground(light));

    await tester.tap(find.text('Leave'));
    await tester.pumpAndSettle();
    expect(await result, isTrue);
  });
}
