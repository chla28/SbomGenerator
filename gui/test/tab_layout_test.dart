import 'package:flutter_test/flutter_test.dart';
import 'package:sbom_generator_gui/models/tab_layout.dart';

void main() {
  final sections = buildTabSections();

  test('chaque indice 0..16 apparaît une seule fois, ids uniques', () {
    final indices = [
      for (final s in sections)
        for (final t in s.tabs) t.index,
    ]..sort();
    expect(indices, List.generate(tabTotal, (i) => i));
    final ids = [
      for (final s in sections)
        for (final t in s.tabs) t.id,
    ];
    expect(ids.toSet().length, ids.length);
  });

  test('section d\'un onglet', () {
    expect(sectionOfIndex(sections, 4)!.id, 'vulns'); // Grype
    expect(sectionOfIndex(sections, 16)!.id, 'generate'); // Machine
    expect(sectionOfIndex(sections, 99), isNull);
  });

  test('onglets masqués : absents, sauf l\'onglet courant', () {
    final vulns = sections.firstWhere((s) => s.id == 'vulns');
    final hidden = {'osv', 'trivy'};
    expect(
      visibleTabs(vulns, hidden, 4).map((t) => t.id),
      ['tasks', 'grype', 'watch'],
    );
    expect(
      visibleTabs(vulns, hidden, 5).map((t) => t.id),
      contains('osv'),
      reason: 'ouvert par la palette : reste affiché tant qu\'on y est',
    );
  });

  test('section sans onglet visible : masquée', () {
    final hidden = {'diff', 'merge'};
    expect(
      visibleSections(sections, hidden, 0).map((s) => s.id),
      isNot(contains('tools')),
    );
    expect(
      visibleSections(sections, hidden, 10).map((s) => s.id),
      contains('tools'),
    );
  });

  test('ordre de parcours : sections puis onglets, en boucle', () {
    final order = visibleOrder(sections, const {}, 0);
    expect(order.first, 16);
    expect(order.last, 11);
    expect(stepVisible(sections, const {}, 11, 1), 16);
    expect(stepVisible(sections, const {}, 16, -1), 11);
    expect(stepVisible(sections, {'preview', 'machine'}, 1, 1), 2);
  });
}
