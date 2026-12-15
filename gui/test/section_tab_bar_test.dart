import 'package:flutter_test/flutter_test.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/tab_layout.dart';
import 'package:sbom_generator_gui/widgets/command_palette.dart';
import 'package:sbom_generator_gui/widgets/section_tab_bar.dart';

import 'support/harness.dart';

void main() {
  late List<TabSection> sections;
  setUp(() => sections = buildTabSections());

  Future<void> show(
    WidgetTester tester, {
    Set<String> hidden = const {},
    int current = 0,
    required ValueChanged<int> onSelect,
    ValueChanged<Set<String>>? onHidden,
    Map<String, String> badges = const {},
  }) => pumpPanel(
    tester,
    SectionTabBar(
      sections: sections,
      hidden: hidden,
      currentIndex: current,
      badges: badges,
      onSelect: onSelect,
      onHiddenChanged: onHidden ?? (_) {},
      onPalette: () {},
    ),
  );

  testWidgets('cinq sections ; seuls les onglets de la section courante',
      (tester) async {
    await show(tester, onSelect: (_) {});
    for (final id in ['generate', 'explore', 'vulns', 'compliance', 'tools']) {
      expect(find.byKey(Key('section-$id')), findsOneWidget);
    }
    expect(find.byKey(const Key('tab-progress')), findsOneWidget);
    expect(find.byKey(const Key('tab-grype')), findsNothing);
  });

  testWidgets('cliquer une section ouvre son premier onglet', (tester) async {
    final picked = <int>[];
    await show(tester, onSelect: picked.add);
    await tester.tap(find.byKey(const Key('section-vulns')));
    await tester.tap(find.byKey(const Key('tab-results')));
    expect(picked, [3, 1]);
  });

  testWidgets('onglets masqués absents de la barre', (tester) async {
    await show(tester, hidden: {'preview'}, onSelect: (_) {});
    expect(find.byKey(const Key('tab-preview')), findsNothing);
    expect(find.byKey(const Key('tab-results')), findsOneWidget);
  });

  testWidgets('badge de comptage', (tester) async {
    await show(tester, onSelect: (_) {}, badges: {'results': '3'});
    expect(find.textContaining('(3)'), findsOneWidget);
  });

  testWidgets('personnaliser : décocher un onglet puis valider',
      (tester) async {
    Set<String>? saved;
    await show(tester, onSelect: (_) {}, onHidden: (h) => saved = h);
    await tester.tap(find.byKey(const Key('tabs-customize')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('visible-osv')));
    await tester.tap(find.byKey(const Key('visible-ok')));
    await tester.pumpAndSettle();
    expect(saved, {'osv'});
  });

  testWidgets('personnaliser : Tout afficher vide la sélection', (tester) async {
    Set<String>? saved;
    await show(
      tester,
      hidden: {'osv', 'trivy'},
      onSelect: (_) {},
      onHidden: (h) => saved = h,
    );
    await tester.tap(find.byKey(const Key('tabs-customize')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('visible-reset')));
    await tester.tap(find.byKey(const Key('visible-ok')));
    await tester.pumpAndSettle();
    expect(saved, isEmpty);
  });

  group('palette', () {
    test('foldForSearch ignore accents et casse', () {
      expect(foldForSearch('Qualité SBOM'), 'qualite sbom');
    });

    test('filtre : tous les mots, titre ou sous-titre', () {
      PaletteEntry e(String t, String s) => PaletteEntry(
        title: t,
        subtitle: s,
        icon: Icons.search,
        run: () {},
      );
      final all = [
        e('Qualité SBOM', 'Conformité'),
        e('Conformité CRA', 'Conformité'),
        e('Grype', 'Vulnérabilités'),
      ];
      expect(filterPalette(all, '').length, 3);
      expect(filterPalette(all, 'qualite').single.title, 'Qualité SBOM');
      expect(filterPalette(all, 'conformite cra').single.title, 'Conformité CRA');
      expect(filterPalette(all, 'vuln grype').single.title, 'Grype');
      expect(filterPalette(all, 'zzz'), isEmpty);
    });

    testWidgets('flèches puis Entrée lancent l\'entrée choisie', (tester) async {
      final ran = <String>[];
      List<PaletteEntry> entries() => [
        for (final n in ['un', 'deux', 'trois'])
          PaletteEntry(
            title: n,
            subtitle: 'sec',
            icon: Icons.search,
            run: () => ran.add(n),
          ),
      ];
      await pumpPanel(
        tester,
        Builder(
          builder: (c) => TextButton(
            key: const Key('open'),
            onPressed: () => showCommandPalette(c, entries()),
            child: const Text('ouvrir'),
          ),
        ),
      );
      await tester.tap(find.byKey(const Key('open')));
      await tester.pumpAndSettle();
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(ran, ['trois']);
    });

    testWidgets('aucun résultat : message', (tester) async {
      await pumpPanel(
        tester,
        Builder(
          builder: (c) => TextButton(
            key: const Key('open'),
            onPressed: () => showCommandPalette(c, const []),
            child: const Text('ouvrir'),
          ),
        ),
      );
      await tester.tap(find.byKey(const Key('open')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('palette-empty')), findsOneWidget);
    });
  });
}
