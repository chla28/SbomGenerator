import 'package:material_ui/material_ui.dart';

import '../i18n.dart';
import '../models/tab_layout.dart';

/// Barre de navigation à deux niveaux : sections en haut, onglets de la
/// section courante dessous. Remplace la `TabBar` unique de 17 onglets.
class SectionTabBar extends StatelessWidget {
  final List<TabSection> sections;
  final Set<String> hidden;
  final int currentIndex;

  /// Compléments de libellé par id d'onglet (ex. nombre de fichiers).
  final Map<String, String> badges;

  /// Ids d'onglets où une activité est en cours (pastille de progression).
  final Set<String> busy;
  final ValueChanged<int> onSelect;
  final ValueChanged<Set<String>> onHiddenChanged;
  final VoidCallback? onPalette;

  const SectionTabBar({
    super.key,
    required this.sections,
    required this.hidden,
    required this.currentIndex,
    required this.onSelect,
    required this.onHiddenChanged,
    this.badges = const {},
    this.busy = const {},
    this.onPalette,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final shown = visibleSections(sections, hidden, currentIndex);
    final current = sectionOfIndex(sections, currentIndex);
    final tabs = current == null
        ? const <TabDef>[]
        : visibleTabs(current, hidden, currentIndex);
    return ColoredBox(
      color: theme.colorScheme.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  child: Row(
                    children: [
                      for (final s in shown)
                        _SectionButton(
                          key: Key('section-${s.id}'),
                          section: s,
                          selected: s.id == current?.id,
                          onTap: () =>
                              onSelect(_target(s, hidden, currentIndex)),
                        ),
                    ],
                  ),
                ),
              ),
              if (onPalette != null)
                IconButton(
                  key: const Key('tabs-palette'),
                  tooltip: tr('Palette de commandes (Ctrl+K)'),
                  icon: const Icon(Icons.search, size: 20),
                  onPressed: onPalette,
                ),
              IconButton(
                key: const Key('tabs-customize'),
                tooltip: tr('Choisir les onglets affichés'),
                icon: const Icon(Icons.tune, size: 20),
                onPressed: () => _customize(context),
              ),
            ],
          ),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 6),
            child: Row(
              children: [
                for (final t in tabs)
                  Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      key: Key('tab-${t.id}'),
                      avatar: busy.contains(t.id)
                          ? const SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Icon(t.icon, size: 16),
                      label: Text(
                        badges[t.id] == null
                            ? t.label
                            : '${t.label} (${badges[t.id]})',
                      ),
                      selected: t.index == currentIndex,
                      onSelected: (_) => onSelect(t.index),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// Onglet à ouvrir en cliquant une section : le premier visible.
  static int _target(TabSection s, Set<String> hidden, int currentIndex) =>
      visibleTabs(s, hidden, currentIndex).first.index;

  Future<void> _customize(BuildContext context) async {
    final result = await showDialog<Set<String>>(
      context: context,
      builder: (_) => TabVisibilityDialog(sections: sections, hidden: hidden),
    );
    if (result != null) onHiddenChanged(result);
  }
}

class _SectionButton extends StatelessWidget {
  final TabSection section;
  final bool selected;
  final VoidCallback onTap;

  const _SectionButton({
    super.key,
    required this.section,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final color = selected ? scheme.primary : scheme.onSurfaceVariant;
    return InkWell(
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          border: Border(
            bottom: BorderSide(
              width: 2,
              color: selected ? scheme.primary : Colors.transparent,
            ),
          ),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(section.icon, size: 18, color: color),
            const SizedBox(width: 6),
            Text(
              section.label,
              style: TextStyle(
                color: color,
                fontWeight: selected ? FontWeight.w600 : FontWeight.normal,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Choix des onglets affichés. Renvoie l'ensemble des ids masqués.
class TabVisibilityDialog extends StatefulWidget {
  final List<TabSection> sections;
  final Set<String> hidden;

  const TabVisibilityDialog({
    super.key,
    required this.sections,
    required this.hidden,
  });

  @override
  State<TabVisibilityDialog> createState() => _TabVisibilityDialogState();
}

class _TabVisibilityDialogState extends State<TabVisibilityDialog> {
  late final Set<String> _hidden = {...widget.hidden};

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(tr('Onglets affichés')),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                tr(
                  'Un onglet masqué reste accessible par la palette de commandes (Ctrl+K).',
                ),
              ),
              for (final s in widget.sections) ...[
                Padding(
                  padding: const EdgeInsets.only(top: 12, bottom: 2),
                  child: Text(
                    s.label,
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                ),
                for (final t in s.tabs)
                  CheckboxListTile(
                    key: Key('visible-${t.id}'),
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text(t.label),
                    value: !_hidden.contains(t.id),
                    onChanged: (on) => setState(
                      () =>
                          on == true ? _hidden.remove(t.id) : _hidden.add(t.id),
                    ),
                  ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('visible-reset'),
          onPressed: () => setState(_hidden.clear),
          child: Text(tr('Tout afficher')),
        ),
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr('Annuler')),
        ),
        FilledButton(
          key: const Key('visible-ok'),
          onPressed: () => Navigator.pop(context, _hidden),
          child: Text(tr('Valider')),
        ),
      ],
    );
  }
}
