import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sbom_generator_gui/models/machine_config.dart';
import 'package:sbom_generator_gui/widgets/machine_panel.dart';

import 'support/harness.dart';

void main() {
  MachineConfig? launched;
  setUp(() => launched = null);

  Future<void> show(WidgetTester tester,
      {bool running = false, MachineConfig? initial}) async {
    await pumpPanel(
      tester,
      MachinePanel(
        isRunning: running,
        initial: initial ?? MachineConfig(outputDir: '/sortie', name: 'poste'),
        onRun: (c) => launched = c,
        pickDirectory: () async => '/choisi',
      ),
    );
  }

  testWidgets('lancer transmet la configuration', (tester) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('machine-run')));
    expect(launched, isNotNull);
    expect(launched!.toArgs(), contains('system'));
  });

  testWidgets('décocher une source met à jour la commande affichée',
      (tester) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('machine-source-snap')));
    await tester.pump();
    final text = tester
        .widget<SelectableText>(find.byKey(const Key('machine-command')))
        .data!;
    expect(text, contains('--skip snap'));
  });

  testWidgets('inventaire complet : pkexec dans la commande', (tester) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('machine-elevate')));
    await tester.pump();
    final text = tester
        .widget<SelectableText>(find.byKey(const Key('machine-command')))
        .data!;
    expect(text, startsWith('pkexec'));
    expect(text, isNot(contains('--allow-non-root')));
  });

  testWidgets('dossiers : ajout puis retrait', (tester) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('machine-add-dir')));
    await settleIo(tester);
    expect(find.text('/choisi'), findsOneWidget);
    await tester.tap(find.byKey(const Key('machine-remove-/choisi')));
    await tester.pump();
    expect(find.text('/choisi'), findsNothing);
  });

  testWidgets('dossier de sortie choisi', (tester) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('machine-pick-output')));
    await settleIo(tester);
    expect(find.text('/choisi'), findsOneWidget);
  });

  FilledButton runButton(WidgetTester tester) =>
      tester.widget<FilledButton>(find.byKey(const Key('machine-run')));

  testWidgets('bouton inactif pendant une génération', (tester) async {
    await show(tester, running: true);
    expect(runButton(tester).onPressed, isNull);
  });

  testWidgets('bouton inactif sans aucune source', (tester) async {
    await show(tester, initial: MachineConfig(outputDir: '/o', sources: {}));
    expect(runButton(tester).onPressed, isNull);
  });
}
