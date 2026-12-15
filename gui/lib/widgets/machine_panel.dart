import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../directory_path.dart';
import '../i18n.dart';
import '../models/machine_config.dart';
import '../models/sbom_config.dart';
import '../services/settings_service.dart';

/// Onglet « Machine » : SBOM de la machine locale (sous-commande `system`).
/// Le lancement passe par [onRun] : la progression, le journal et les fichiers
/// produits suivent le même flux que les autres générations.
class MachinePanel extends StatefulWidget {
  final bool isRunning;
  final void Function(MachineConfig config)? onRun;

  /// Sélecteur de dossier (injectable pour les tests).
  final Future<String?> Function()? pickDirectory;

  /// Réglages initiaux (tests).
  final MachineConfig? initial;

  const MachinePanel({
    super.key,
    this.isRunning = false,
    this.onRun,
    this.pickDirectory,
    this.initial,
  });

  @override
  State<MachinePanel> createState() => _MachinePanelState();
}

class _MachinePanelState extends State<MachinePanel>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;

  late final MachineConfig _c = widget.initial ?? MachineConfig();
  late final _nameCtrl = TextEditingController(text: _c.name);

  @override
  void dispose() {
    _nameCtrl.dispose();
    super.dispose();
  }

  Future<String?> _pickDir(String title) =>
      (widget.pickDirectory ??
      () => FilePicker.pickDirectory(
        dialogTitle: title,
      ).then((uri) => uri?.toDirectoryPath()))();

  Future<void> _addScanDir() async {
    final dir = await _pickDir(tr('Dossier à parcourir en plus'));
    if (dir == null || _c.scanDirs.contains(dir)) return;
    setState(() => _c.scanDirs.add(dir));
  }

  Future<void> _pickOutput() async {
    final dir = await _pickDir(tr('Dossier de sortie'));
    if (dir != null) setState(() => _c.outputDir = dir);
  }

  Widget _title(String text, {String? help}) => Padding(
    padding: const EdgeInsets.only(top: 18, bottom: 6),
    child: Row(
      children: [
        Text(text, style: Theme.of(context).textTheme.titleSmall),
        if (help != null) ...[
          const SizedBox(width: 6),
          Tooltip(message: help, child: const Icon(Icons.info_outline, size: 15)),
        ],
      ],
    ),
  );

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final canRun = _c.isValid && !widget.isRunning && widget.onRun != null;
    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            tr('SBOM de la machine locale'),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 4),
          Text(
            tr('Inventorie les paquets installés (distribution, langages, Flatpak, Snap), les binaires posés à la main et les projets du disque.'),
          ),
          _title(
            tr('Sources'),
            help: tr('Décocher une source l\'exclut de l\'inventaire (--skip).'),
          ),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              for (final s in machineSources)
                FilterChip(
                  key: Key('machine-source-$s'),
                  label: Text(s),
                  selected: _c.sources.contains(s),
                  onSelected: (on) => setState(
                    () => on ? _c.sources.add(s) : _c.sources.remove(s),
                  ),
                ),
            ],
          ),
          _title(
            tr('Dossiers supplémentaires'),
            help: tr('Racines parcourues en plus de /usr, /opt, /srv et /var/www (--scan-dir).'),
          ),
          for (final d in _c.scanDirs)
            ListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              title: Text(d),
              trailing: IconButton(
                key: Key('machine-remove-$d'),
                icon: const Icon(Icons.close, size: 18),
                onPressed: () => setState(() => _c.scanDirs.remove(d)),
              ),
            ),
          Align(
            alignment: Alignment.centerLeft,
            child: OutlinedButton.icon(
              key: const Key('machine-add-dir'),
              onPressed: _addScanDir,
              icon: const Icon(Icons.create_new_folder_outlined, size: 18),
              label: Text(tr('Ajouter un dossier')),
            ),
          ),
          const SizedBox(height: 8),
          SwitchListTile(
            key: const Key('machine-containers'),
            contentPadding: EdgeInsets.zero,
            title: Text(tr('Analyser les conteneurs')),
            subtitle: Text(
              tr('Images locales et conteneurs en cours (Podman, Docker) ; tous les comptes si l\'inventaire est complet. Demande syft.'),
            ),
            value: _c.containers,
            onChanged: (v) => setState(() => _c.containers = v),
          ),
          _title(tr('Formats')),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              for (final f in allFormats)
                FilterChip(
                  key: Key('machine-format-$f'),
                  label: Text(formatLabel(f)),
                  selected: _c.formats.contains(f),
                  onSelected: (on) => setState(
                    () => on ? _c.formats.add(f) : _c.formats.remove(f),
                  ),
                ),
            ],
          ),
          _title(tr('Sortie')),
          TextField(
            key: const Key('machine-name'),
            controller: _nameCtrl,
            decoration: InputDecoration(
              labelText: tr('Nom du document (vide : nom d\'hôte)'),
              border: const OutlineInputBorder(),
              isDense: true,
            ),
            onChanged: (v) => setState(() => _c.name = v),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: Text(
                  _c.outputDir.isEmpty ? tr('Aucun dossier choisi') : _c.outputDir,
                  key: const Key('machine-output-dir'),
                ),
              ),
              OutlinedButton.icon(
                key: const Key('machine-pick-output'),
                onPressed: _pickOutput,
                icon: const Icon(Icons.folder_open, size: 18),
                label: Text(tr('Choisir')),
              ),
            ],
          ),
          const SizedBox(height: 8),
          SwitchListTile(
            key: const Key('machine-elevate'),
            contentPadding: EdgeInsets.zero,
            title: Text(tr('Inventaire complet (root)')),
            subtitle: Text(
              tr('Relance la CLI avec pkexec : une fenêtre demande le mot de passe. Sans cela, l\'inventaire est partiel (dossiers et bases protégés illisibles). Les fichiers produits appartiennent alors à root.'),
            ),
            value: _c.elevate,
            onChanged: (v) => setState(() => _c.elevate = v),
          ),
          const SizedBox(height: 8),
          SelectableText(
            _c.toCommandLine(SettingsService.cliBinary),
            key: const Key('machine-command'),
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
          ),
          const SizedBox(height: 12),
          Align(
            alignment: Alignment.centerLeft,
            child: FilledButton.icon(
              key: const Key('machine-run'),
              onPressed: canRun ? () => widget.onRun!(_c) : null,
              icon: const Icon(Icons.computer_outlined),
              label: Text(tr('Générer le SBOM de la machine')),
            ),
          ),
        ],
      ),
    );
  }
}
