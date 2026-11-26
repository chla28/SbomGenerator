// Panneau de résultats : progression, résultats et parcours de tous
// les onglets avec des SBOM générés.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/sbom_result.dart';
import 'package:sbom_generator_gui/widgets/results_panel.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/harness.dart';
import 'support/samples.dart';

void main() {
  late Directory tmp;
  setUp(() {
    SharedPreferences.setMockInitialValues({});
    tmp = Directory.systemTemp.createTempSync('results_');
  });
  tearDown(() => tmp.deleteSync(recursive: true));

  ResultsPanel panel({
    List<OutputFile> files = const [],
    List<String> logs = const [],
    List<String> warnings = const [],
    String? fatalError,
    bool running = false,
    bool pdf = false,
    int? exitCode,
  }) => ResultsPanel(
    logLines: logs,
    outputFiles: files,
    warnings: warnings,
    fatalError: fatalError,
    isRunning: running,
    isPdfRunning: pdf,
    exitCode: exitCode,
    progressCurrent: 3,
    progressTotal: 10,
    progressPercent: 30,
    progressLabel: 'paquet-x',
    sbomqsOutput: exitCode == null ? null : 'score 7.5',
  );

  testWidgets('génération en cours : progression et journaux copiables', (
    tester,
  ) async {
    final copied = <String>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied.add((call.arguments as Map)['text'] as String);
        }
        return null;
      },
    );
    await pumpPanel(
      tester,
      panel(logs: ['ligne un', 'Warning: attention'], running: true, pdf: true),
    );
    expect(find.textContaining('3 / 10 paquets'), findsOneWidget);
    expect(find.textContaining('asciidoctor-pdf'), findsOneWidget);

    // La barre d'export des journaux n'apparaît qu'une fois l'analyse finie.
    // Repartir d'un panneau neuf : la fin d'analyse bascule sur « Résultats ».
    await tester.pumpWidget(const SizedBox());
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: panel(logs: ['ligne un'], exitCode: 0)),
      ),
    );
    await tester.pump();
    await tester.tap(find.text('Copier'));
    await tester.pump();
    expect(copied.single, contains('ligne un'));
  });

  testWidgets('échec : code retour et erreur fatale', (tester) async {
    await pumpPanel(
      tester,
      panel(exitCode: 1, fatalError: 'tout casse', logs: ['Error: x']),
    );
    await tester.tap(find.textContaining('Résultats'));
    await tester.pumpAndSettle();
    expect(find.textContaining('tout casse'), findsWidgets);
  });

  testWidgets('succès : résultats et tous les onglets', (tester) async {
    final cdx = File('${tmp.path}/a.cdx.json')
      ..writeAsStringSync(cyclonedx([('liba', '1.0', 'MIT')]));
    final csv = File('${tmp.path}/a.csv')..writeAsStringSync('name\nliba\n');
    // Pendant le glissement entre onglets, des nœuds sémantiques hors écran
    // (suffixe de champ de l'onglet Qualité) font protester le framework.
    final previous = FlutterError.onError;
    FlutterError.onError = (d) {
      if (!d.exceptionAsString().contains('Invisible SemanticsNodes')) {
        previous?.call(d);
      }
    };
    addTearDown(() => FlutterError.onError = previous);
    final state = GlobalKey<ResultsPanelState>();
    await pumpPanel(
      tester,
      ResultsPanel(
        key: state,
        logLines: const ['ok'],
        outputFiles: [
          OutputFile(path: cdx.path, size: '1 KB'),
          OutputFile(path: csv.path, size: '1 KB'),
        ],
        warnings: const ['⚠ un avertissement'],
        isRunning: false,
        exitCode: 0,
        sbomqsOutput: 'score 7.5',
      ),
    );

    for (var i = 0; i < state.currentState!.tabCount; i++) {
      state.currentState!.selectTab(i);
      // Certains onglets gardent une animation en cours : pas de pumpAndSettle.
      await tester.pump(const Duration(milliseconds: 400));
      await settleIo(tester, rounds: 3);
      expect(tester.takeException(), isNull, reason: 'onglet $i');
    }

    state.currentState!.selectTab(1);
    await tester.pump(const Duration(milliseconds: 400));
    await settleIo(tester, rounds: 2);
    expect(find.textContaining('un avertissement'), findsWidgets);
    expect(find.textContaining('a.cdx.json'), findsWidgets);
  });
}
