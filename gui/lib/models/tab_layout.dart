import 'package:material_ui/material_ui.dart';

import '../i18n.dart';

/// Un onglet du panneau de résultats. [index] est sa position dans le
/// `TabBarView` : les panneaux gardent leur ordre, seule la navigation change.
class TabDef {
  final String id;
  final int index;
  final String label;
  final IconData icon;
  const TabDef(this.id, this.index, this.label, this.icon);
}

/// Un groupe d'onglets de la barre à deux niveaux.
class TabSection {
  final String id;
  final String label;
  final IconData icon;
  final List<TabDef> tabs;
  const TabSection(this.id, this.label, this.icon, this.tabs);
}

/// Nombre total d'onglets (longueur du contrôleur et du `TabBarView`).
const tabTotal = 17;

/// Sections et onglets. Construit à l'appel : les libellés dépendent de la
/// langue courante.
List<TabSection> buildTabSections() => [
  TabSection('generate', tr('Générer'), Icons.play_circle_outline, [
    TabDef('machine', 16, tr('Machine'), Icons.computer_outlined),
    TabDef('progress', 0, tr('Progression'), Icons.terminal),
    TabDef('results', 1, tr('Résultats'), Icons.assignment_outlined),
    TabDef('preview', 14, tr('Aperçu'), Icons.preview_outlined),
  ]),
  TabSection('explore', tr('Explorer'), Icons.travel_explore_outlined, [
    TabDef('dashboard', 2, tr('Tableau de bord'), Icons.dashboard_outlined),
    TabDef('viewer', 13, tr('Visionneuse'), Icons.visibility_outlined),
    TabDef('tree', 9, tr('Arborescence'), Icons.account_tree_outlined),
    TabDef('licenses', 12, tr('Licences'), Icons.balance_outlined),
  ]),
  TabSection('vulns', tr('Vulnérabilités'), Icons.security_outlined, [
    TabDef('tasks', 3, tr('Tâches'), Icons.playlist_play),
    TabDef('grype', 4, 'Grype', Icons.security_outlined),
    TabDef('osv', 5, 'OSV-Scanner', Icons.plagiarism_outlined),
    TabDef('trivy', 6, 'Trivy', Icons.shield_outlined),
    TabDef('watch', 15, tr('Suivi'), Icons.monitor_heart_outlined),
  ]),
  TabSection('compliance', tr('Conformité'), Icons.gpp_good_outlined, [
    TabDef('cra', 7, tr('Conformité CRA'), Icons.gpp_good_outlined),
    TabDef('quality', 8, tr('Qualité SBOM'), Icons.verified_outlined),
  ]),
  TabSection('tools', tr('Outils'), Icons.build_outlined, [
    TabDef('diff', 10, tr('Comparaison'), Icons.compare_arrows),
    TabDef('merge', 11, tr('Fusion'), Icons.merge_type),
  ]),
];

/// Section contenant l'onglet d'indice [index].
TabSection? sectionOfIndex(List<TabSection> sections, int index) {
  for (final s in sections) {
    if (s.tabs.any((t) => t.index == index)) return s;
  }
  return null;
}

/// Onglets affichés d'une section : les non masqués, plus l'onglet courant
/// même masqué (on y est arrivé par la palette ou un raccourci).
List<TabDef> visibleTabs(
  TabSection section,
  Set<String> hidden,
  int currentIndex,
) => [
  for (final t in section.tabs)
    if (!hidden.contains(t.id) || t.index == currentIndex) t,
];

/// Sections affichées : celles qui ont au moins un onglet visible.
List<TabSection> visibleSections(
  List<TabSection> sections,
  Set<String> hidden,
  int currentIndex,
) => [
  for (final s in sections)
    if (visibleTabs(s, hidden, currentIndex).isNotEmpty) s,
];

/// Indices des onglets visibles dans l'ordre d'affichage (sections puis
/// onglets) : sert à Ctrl+PgSuiv / Ctrl+PgPréc.
List<int> visibleOrder(
  List<TabSection> sections,
  Set<String> hidden,
  int currentIndex,
) => [
  for (final s in visibleSections(sections, hidden, currentIndex))
    for (final t in visibleTabs(s, hidden, currentIndex)) t.index,
];

/// Onglet voisin de [currentIndex] dans [visibleOrder], en boucle.
int stepVisible(
  List<TabSection> sections,
  Set<String> hidden,
  int currentIndex,
  int delta,
) {
  final order = visibleOrder(sections, hidden, currentIndex);
  final at = order.indexOf(currentIndex);
  if (at < 0) return order.first;
  return order[(at + delta) % order.length];
}
