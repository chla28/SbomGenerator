import 'package:material_ui/material_ui.dart';
import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_test/flutter_test.dart';
import 'package:sbom_generator_gui/home_screen.dart';
import 'package:sbom_generator_gui/l10n/l10n.dart';
import 'package:sbom_generator_gui/widgets/results_panel.dart';
import 'package:shared_preferences/shared_preferences.dart';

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

Future<void> _ctrl(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
  await tester.sendKeyEvent(key);
  await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
  await tester.pump(const Duration(milliseconds: 400));
}

/// La police de test (Ahem) est plus large que la vraie : les débordements de
/// mise en page du panneau de configuration n'ont pas d'intérêt ici.
void _ignoreOverflow() {
  final old = FlutterError.onError;
  FlutterError.onError = (d) {
    if (d.toString().contains('overflowed')) return;
    old?.call(d);
  };
  addTearDown(() => FlutterError.onError = old);
}

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  testWidgets('Ctrl+chiffre : sections ; Alt+chiffre : onglets ; PgSuiv/PgPréc',
      (tester) async {
    _ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await tester.pump();

    int tab() => tester
        .state<ResultsPanelState>(find.byType(ResultsPanel))
        .currentIndex;

    expect(tab(), 0, reason: 'Progression au démarrage');
    await _ctrl(tester, LogicalKeyboardKey.digit2);
    expect(tab(), 2, reason: 'Ctrl+2 = section Explorer, tableau de bord');
    await _ctrl(tester, LogicalKeyboardKey.digit3);
    expect(tab(), 3, reason: 'Ctrl+3 = section Vulnérabilités, Tâches');
    await _ctrl(tester, LogicalKeyboardKey.pageDown);
    expect(tab(), 4, reason: 'onglet suivant : Grype');
    await _ctrl(tester, LogicalKeyboardKey.pageUp);
    await _ctrl(tester, LogicalKeyboardKey.pageUp);
    expect(tab(), 12, reason: 'avant Tâches : Licences');
  });

  testWidgets('Alt+chiffre choisit un onglet de la section courante',
      (tester) async {
    _ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await tester.pump();
    int tab() => tester
        .state<ResultsPanelState>(find.byType(ResultsPanel))
        .currentIndex;

    await tester.sendKeyDownEvent(LogicalKeyboardKey.altLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.digit3);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.altLeft);
    await tester.pump(const Duration(milliseconds: 400));
    expect(tab(), 1, reason: 'Générer : Machine, Progression, Résultats…');
  });

  testWidgets('Ctrl+K ouvre la palette ; Entrée ouvre l\'onglet choisi',
      (tester) async {
    _ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await tester.pump();

    await _ctrl(tester, LogicalKeyboardKey.keyK);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('palette-field')), findsOneWidget);
    await tester.enterText(find.byKey(const Key('palette-field')), 'trivy');
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('palette-field')), findsNothing);
    expect(
      tester.state<ResultsPanelState>(find.byType(ResultsPanel)).currentIndex,
      6,
    );
  });

  testWidgets('Ctrl+/ affiche la liste des raccourcis', (tester) async {
    _ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await tester.pump();

    await _ctrl(tester, LogicalKeyboardKey.slash);
    await tester.pumpAndSettle();
    expect(find.text('Raccourcis clavier'), findsWidgets);
    expect(find.text('Ctrl+Entrée'), findsOneWidget);
    await tester.tap(find.text('Fermer'));
    await tester.pumpAndSettle();
    expect(find.text('Ctrl+Entrée'), findsNothing);

    // Le bouton de la barre d'application fait de même.
    await tester.tap(find.byTooltip('Raccourcis clavier'));
    await tester.pumpAndSettle();
    expect(find.text('Ctrl+Entrée'), findsOneWidget);
  });

  testWidgets('Échap sans exécution en cours : sans effet', (tester) async {
    _ignoreOverflow();
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(_app());
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pump();
    expect(find.byType(HomeScreen), findsOneWidget);
  });
}
