// Onglet Qualité SBOM : saisie, profils et sélection de fichier. sbomqs et
// sbom-scorecard ne sont pas lancés.
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/sbom_result.dart';
import 'package:sbom_generator_gui/widgets/quality_panel.dart';

import 'support/harness.dart';

void main() {
  testWidgets('état initial, SBOM généré proposé et profils cochables', (
    tester,
  ) async {
    await pumpPanel(
      tester,
      const QualityPanel(
        outputFiles: [OutputFile(path: '/tmp/q.cdx.json', size: '1 KB')],
      ),
    );
    expect(find.text('/tmp/q.cdx.json'), findsOneWidget);
    expect(find.text('Évaluation de la qualité SBOM'), findsOneWidget);

    final chips = find.byType(FilterChip);
    expect(chips, findsWidgets);
    await tester.tap(chips.first);
    await tester.pumpAndSettle();
    expect(tester.widget<FilterChip>(chips.first).selected, isTrue);
    await tester.tap(chips.first);
    await tester.pumpAndSettle();
    expect(tester.widget<FilterChip>(chips.first).selected, isFalse);
  });

  testWidgets('choix d\'un fichier par le dialogue', (tester) async {
    FakeFilePicker.install(['/tmp/choisi.spdx.json']);
    await pumpPanel(tester, const QualityPanel(outputFiles: []));
    await tester.tap(find.byIcon(Icons.folder_open_outlined).first);
    await tester.pumpAndSettle();
    if (find.byType(MenuItemButton).evaluate().isNotEmpty) {
      await tester.tap(find.byType(MenuItemButton).first);
      await tester.pumpAndSettle();
    }
    expect(find.text('/tmp/choisi.spdx.json'), findsOneWidget);
  });
}
