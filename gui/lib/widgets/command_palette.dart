import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../i18n.dart';

/// Une entrée de la palette : un onglet à ouvrir ou une action à lancer.
class PaletteEntry {
  final String title;
  final String subtitle;
  final IconData icon;
  final String? shortcut;
  final VoidCallback run;

  const PaletteEntry({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.run,
    this.shortcut,
  });
}

/// Minuscules sans accents : « Qualité » est trouvé en tapant « qualite ».
String foldForSearch(String s) {
  const from = 'àâäçéèêëîïôöùûüÿœ';
  const to = 'aaaceeeeiioouuuyo';
  final b = StringBuffer();
  for (final c in s.toLowerCase().split('')) {
    final i = from.indexOf(c);
    b.write(i < 0 ? c : to[i]);
  }
  return b.toString();
}

/// Entrées dont le titre ou le sous-titre contient tous les mots de [query].
List<PaletteEntry> filterPalette(List<PaletteEntry> all, String query) {
  final words = foldForSearch(query).split(RegExp(r'\s+'))
    ..removeWhere((w) => w.isEmpty);
  if (words.isEmpty) return all;
  return [
    for (final e in all)
      if (words.every(
        (w) => foldForSearch('${e.title} ${e.subtitle}').contains(w),
      ))
        e,
  ];
}

/// Ouvre la palette de commandes (Ctrl+K).
Future<void> showCommandPalette(
  BuildContext context,
  List<PaletteEntry> entries,
) => showDialog<void>(
  context: context,
  builder: (_) => _PaletteDialog(entries: entries),
);

class _PaletteDialog extends StatefulWidget {
  final List<PaletteEntry> entries;
  const _PaletteDialog({required this.entries});

  @override
  State<_PaletteDialog> createState() => _PaletteDialogState();
}

class _PaletteDialogState extends State<_PaletteDialog> {
  final _ctrl = TextEditingController();
  List<PaletteEntry> _shown = const [];
  int _selected = 0;

  @override
  void initState() {
    super.initState();
    _shown = widget.entries;
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  void _filter(String q) => setState(() {
    _shown = filterPalette(widget.entries, q);
    _selected = 0;
  });

  void _move(int delta) {
    if (_shown.isEmpty) return;
    setState(() => _selected = (_selected + delta) % _shown.length);
  }

  void _run(PaletteEntry e) {
    Navigator.pop(context);
    e.run();
  }

  @override
  Widget build(BuildContext context) {
    return Dialog(
      alignment: Alignment.topCenter,
      insetPadding: const EdgeInsets.only(top: 80, left: 24, right: 24),
      child: SizedBox(
        width: 560,
        height: 420,
        child: CallbackShortcuts(
          bindings: {
            const SingleActivator(LogicalKeyboardKey.arrowDown): () => _move(1),
            const SingleActivator(LogicalKeyboardKey.arrowUp): () => _move(-1),
            const SingleActivator(LogicalKeyboardKey.enter): () {
              if (_shown.isNotEmpty) _run(_shown[_selected]);
            },
          },
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.all(12),
                child: TextField(
                  key: const Key('palette-field'),
                  controller: _ctrl,
                  autofocus: true,
                  onChanged: _filter,
                  decoration: InputDecoration(
                    prefixIcon: const Icon(Icons.search),
                    hintText: tr('Aller à un onglet ou lancer une action…'),
                    border: const OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
              ),
              Expanded(
                child: _shown.isEmpty
                    ? Center(
                        key: const Key('palette-empty'),
                        child: Text(tr('Aucun résultat')),
                      )
                    : ListView.builder(
                        itemCount: _shown.length,
                        itemBuilder: (_, i) {
                          final e = _shown[i];
                          return ListTile(
                            key: Key('palette-item-$i'),
                            dense: true,
                            selected: i == _selected,
                            leading: Icon(e.icon, size: 20),
                            title: Text(e.title),
                            subtitle: Text(e.subtitle),
                            trailing: e.shortcut == null
                                ? null
                                : Text(
                                    e.shortcut!,
                                    style: Theme.of(
                                      context,
                                    ).textTheme.bodySmall,
                                  ),
                            onTap: () => _run(e),
                          );
                        },
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
