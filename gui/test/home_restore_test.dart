import 'dart:convert';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/home_screen.dart';
import 'package:sbom_generator_gui/l10n/l10n.dart';
import 'package:sbom_generator_gui/services/settings_service.dart';
import 'package:sbom_generator_gui/widgets/results_panel.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/harness.dart';

Widget _app() => MaterialApp(
  locale: const Locale('fr'),
  localizationsDelegates: const [
    GlobalMaterialLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
  ],
  supportedLocales: supportedAppLocales,
  home: HomeScreen(
    themeMode: ThemeMode.light,
    onThemeToggle: () {},
    themeIndex: 0,
    onThemeIndexChanged: (_) {},
    onLanguageChanged: (_) {},
  ),
);

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('restore_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  void ignoreOverflow() {
    final old = FlutterError.onError;
    FlutterError.onError = (d) {
      if (d.toString().contains('overflowed')) return;
      old?.call(d);
    };
    addTearDown(() => FlutterError.onError = old);
  }

  Future<void> start(WidgetTester tester) async {
    ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await settleIo(tester);
    await tester.pump(const Duration(milliseconds: 400));
  }

  testWidgets('dernière génération rouverte au démarrage', (tester) async {
    final sbom = File('${tmp.path}/a.cdx.json')..writeAsStringSync('{}');
    SharedPreferences.setMockInitialValues({
      'last_outputs_v1': jsonEncode([
        {'path': sbom.path, 'size': '1 KB'},
        {'path': '${tmp.path}/disparu.cdx.json', 'size': '1 KB'},
      ]),
    });
    await start(tester);
    expect(
      tester.state<ResultsPanelState>(find.byType(ResultsPanel)).currentIndex,
      1,
      reason: 'ouvre l\'onglet Résultats',
    );
    expect(find.textContaining('a.cdx.json'), findsWidgets);
    expect(find.textContaining('disparu'), findsNothing);
  });

  testWidgets('aucun fichier restant : démarrage normal', (tester) async {
    SharedPreferences.setMockInitialValues({
      'last_outputs_v1': jsonEncode([
        {'path': '${tmp.path}/disparu.cdx.json', 'size': '1 KB'},
      ]),
    });
    await start(tester);
    expect(
      tester.state<ResultsPanelState>(find.byType(ResultsPanel)).currentIndex,
      0,
    );
  });

  testWidgets('onglets masqués mémorisés', (tester) async {
    SharedPreferences.setMockInitialValues({
      'hidden_tabs_v1': ['preview'],
    });
    await start(tester);
    expect(find.byKey(const Key('tab-preview')), findsNothing);
    expect(find.byKey(const Key('tab-results')), findsOneWidget);
  });

  test('SettingsService : aller-retour des derniers fichiers et onglets',
      () async {
    SharedPreferences.setMockInitialValues({});
    await SettingsService.saveLastOutputs([(path: '/x/a.json', size: '2 KB')]);
    final back = await SettingsService.loadLastOutputs();
    expect(back.single.path, '/x/a.json');
    await SettingsService.saveHiddenTabs({'osv', 'trivy'});
    expect(await SettingsService.loadHiddenTabs(), {'osv', 'trivy'});
  });
}
