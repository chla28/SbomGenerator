import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/widgets/sbom_viewer_panel.dart';

import 'support/harness.dart';
import 'support/samples.dart';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('viewer_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  String write(String name, String content) =>
      (File('${tmp.path}/$name')..writeAsStringSync(content)).path;

  final comps = [
    ('libzeta', '3.0', 'MIT'),
    ('appalpha', '1.0', 'ISC'),
    ('libbeta', '2.0', ''),
  ];

  Future<void> open(WidgetTester tester, String path) async {
    FakeFilePicker.install([path]);
    await pumpPanel(tester, const SbomViewerPanel());
    await tester.tap(
      find.widgetWithText(FilledButton, 'Ouvrir un fichier SBOM…'),
    );
    await settleIo(tester);
  }

  double top(WidgetTester tester, String text) =>
      tester.getTopLeft(find.text(text).first).dy;

  testWidgets('CycloneDX : tableau, tri par nom et recherche', (tester) async {
    await open(tester, write('a.cdx.json', cyclonedx(comps)));
    expect(find.text('appli'), findsOneWidget);
    expect(find.text('CycloneDX 1.6'), findsOneWidget);
    // La colonne « Nom » est déjà la colonne de tri : un clic inverse l'ordre.
    await tester.tap(find.text('Nom').first);
    await tester.pumpAndSettle();
    expect(top(tester, 'libzeta'), lessThan(top(tester, 'appalpha')));
    await tester.tap(find.text('Nom').first);
    await tester.pumpAndSettle();
    expect(top(tester, 'appalpha'), lessThan(top(tester, 'libzeta')));
    for (final column in ['Version', 'Licence']) {
      await tester.tap(find.text(column).first);
      await tester.pumpAndSettle();
    }

    await tester.enterText(find.byType(TextField).first, 'beta');
    await tester.pumpAndSettle();
    expect(find.text('libbeta'), findsOneWidget);
    expect(find.text('libzeta'), findsNothing);
    await tester.enterText(find.byType(TextField).first, 'zzz');
    await tester.pumpAndSettle();
    expect(find.text('Aucun résultat'), findsOneWidget);
  });

  testWidgets('filtre par type, détail d\'un composant et copie du PURL', (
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
    await open(tester, write('a.cdx.json', cyclonedx(comps)));

    await tester.tap(find.byType(DropdownButton<String>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('application').last);
    await tester.pumpAndSettle();
    expect(find.text('appalpha'), findsOneWidget);
    expect(find.text('libzeta'), findsNothing);

    await tester.tap(find.text('appalpha'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Composant appalpha'), findsWidgets);
    await tester.tap(find.byTooltip('Copier le PURL'));
    await tester.pumpAndSettle();
    expect(copied, ['pkg:npm/appalpha@1.0']);
    expect(find.text('PURL copié'), findsOneWidget);
  });

  for (final (label, content, format) in [
    ('SPDX 2.3', spdx2(comps), 'SPDX-2.3'),
    ('SPDX 3.0', spdx3(comps), 'SPDX 3.0 JSON-LD'),
  ]) {
    testWidgets('$label : composants et détail', (tester) async {
      await open(tester, write('a.spdx.json', content));
      expect(find.text(format), findsOneWidget);
      expect(find.text('libzeta'), findsOneWidget);
      await tester.tap(find.text('libzeta'));
      await tester.pumpAndSettle();
      expect(find.textContaining('pkg:npm/libzeta@3.0'), findsWidgets);
    });
  }

  testWidgets('SBOM par couche : sélecteur et ouverture d\'une couche', (
    tester,
  ) async {
    final global = write('img.cdx.json', cyclonedx(comps));
    write(
      'img.layer-01-aaaaaaaaaaaa.cdx.json',
      cyclonedx([('libzeta', '3.0', 'MIT')]),
    );
    await open(tester, global);
    // Plusieurs lectures enchaînées (global, libellés des couches).
    await settleIo(tester, rounds: 20);
    expect(find.byKey(const Key('layer-selector')), findsOneWidget);
    await tester.tap(find.byKey(const Key('layer-selector')));
    await tester.pumpAndSettle();
    await tester.tap(find.textContaining('Couche 1/1').last);
    await settleIo(tester, rounds: 20);
    expect(find.text('libzeta'), findsOneWidget);
    expect(find.text('libbeta'), findsNothing);
  });

  testWidgets('fichier illisible : message d\'erreur', (tester) async {
    await open(tester, write('bad.json', '{'));
    expect(find.textContaining('Impossible de parser'), findsOneWidget);
  });

  testWidgets('dialogue annulé : rien ne change', (tester) async {
    FakeFilePicker.install([null]);
    await pumpPanel(tester, const SbomViewerPanel());
    await tester.tap(
      find.widgetWithText(FilledButton, 'Ouvrir un fichier SBOM…'),
    );
    await settleIo(tester, rounds: 2);
    expect(find.text('Aucun fichier SBOM chargé'), findsOneWidget);
  });
}
