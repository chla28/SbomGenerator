import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/sbom_result.dart';
import 'package:sbom_generator_gui/widgets/sbom_diff_panel.dart';

import 'support/harness.dart';
import 'support/samples.dart';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('diff_panel_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  String write(String name, String content) =>
      (File('${tmp.path}/$name')..writeAsStringSync(content)).path;

  final before = [
    ('libgone', '1.0', 'MIT'),
    ('libup', '1.0', 'MIT'),
    ('libsame', '1.0', 'MIT'),
  ];
  final after = [
    ('libnew', '1.0', ''),
    ('libup', '2.0', 'ISC'),
    ('libsame', '1.0', 'MIT'),
  ];

  Future<void> choose(WidgetTester tester, int slot, String file) async {
    await tester.tap(find.byTooltip('Fichiers générés').at(slot));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, file));
    await settleIo(tester);
  }

  Future<void> compare(
    WidgetTester tester,
    String Function(List<(String, String, String)>) format,
    String ext,
  ) async {
    final a = write('a.$ext', format(before));
    final b = write('b.$ext', format(after));
    await pumpPanel(
      tester,
      SbomDiffPanel(
        outputFiles: [
          OutputFile(path: a, size: '1 KB'),
          OutputFile(path: b, size: '1 KB'),
        ],
      ),
    );
    await choose(tester, 0, 'a.$ext');
    await choose(tester, 1, 'b.$ext');
    await tester.tap(find.widgetWithText(FilledButton, 'Comparer').first);
    await tester.pumpAndSettle();
  }

  for (final (label, format, ext) in [
    ('CycloneDX', cyclonedx, 'cdx.json'),
    ('SPDX 2.3', spdx2, 'spdx.json'),
    ('SPDX 3.0', spdx3, 'spdx3.jsonld'),
  ]) {
    testWidgets('$label : ajouts, suppressions et modifications', (
      tester,
    ) async {
      await compare(tester, format, ext);
      expect(find.textContaining('Ajoutés (1)'), findsOneWidget);
      expect(find.textContaining('Supprimés (1)'), findsOneWidget);
      expect(find.textContaining('Modifiés (1)'), findsOneWidget);
      expect(find.text('libnew'), findsOneWidget);
      expect(find.text('libgone'), findsOneWidget);
    });
  }

  testWidgets('filtres et recherche', (tester) async {
    await compare(tester, cyclonedx, 'cdx.json');
    expect(find.text('libsame'), findsNothing);
    await tester.tap(find.textContaining('Inchangés (1)'));
    await tester.pumpAndSettle();
    expect(find.text('libsame'), findsOneWidget);
    await tester.tap(find.textContaining('Ajoutés (1)'));
    await tester.pumpAndSettle();
    expect(find.text('libnew'), findsNothing);

    await tester.enterText(find.byType(TextField), 'zzz');
    await tester.pumpAndSettle();
    expect(find.textContaining('Aucun résultat pour "zzz"'), findsOneWidget);
    await tester.enterText(find.byType(TextField), 'gone');
    await tester.pumpAndSettle();
    expect(find.text('libgone'), findsOneWidget);
    expect(find.text('libup'), findsNothing);
  });

  testWidgets('fichier illisible : « Format non reconnu » via le dialogue', (
    tester,
  ) async {
    FakeFilePicker.install([write('x.json', 'pas du json'), null]);
    await pumpPanel(tester, const SbomDiffPanel(outputFiles: []));
    await tester.tap(find.byTooltip('Ouvrir un fichier…').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byType(MenuItemButton).first);
    await settleIo(tester);
    expect(find.textContaining('Format non reconnu'), findsOneWidget);
  });
}
