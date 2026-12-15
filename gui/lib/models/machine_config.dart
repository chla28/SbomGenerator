import 'dart:io';

import 'package:path/path.dart' as p;

/// Sources de la sous-commande `system` (même liste que `hostSources` du CLI ;
/// la GUI est autonome et n'importe pas le paquet CLI).
const machineSources = [
  'distro',
  'python',
  'npm',
  'maven',
  'gem',
  'go',
  'cargo',
  'flatpak',
  'snap',
  'binaries',
  'disk',
];

/// Réglages de l'onglet « Machine » : SBOM de la machine locale.
class MachineConfig {
  /// Sources inventoriées.
  Set<String> sources;

  /// Racines supplémentaires parcourues (`--scan-dir`).
  List<String> scanDirs;

  /// Analyse aussi les images et conteneurs (`--containers`).
  bool containers;
  Set<String> formats;

  /// Nom du document ; vide = nom d'hôte.
  String name;
  String outputDir;

  /// Relance la CLI en root via `pkexec` (inventaire complet).
  bool elevate;

  MachineConfig({
    Set<String>? sources,
    List<String>? scanDirs,
    this.containers = false,
    Set<String>? formats,
    this.name = '',
    String? outputDir,
    this.elevate = false,
  })  : sources = sources ?? {...machineSources},
        scanDirs = scanDirs ?? [],
        formats = formats ?? {'cyclonedx'},
        outputDir = outputDir ?? Platform.environment['HOME'] ?? '';

  /// Préfixe des fichiers produits (le CLI ajoute l'extension de chaque format).
  String get outputBase {
    final base = name.trim().isEmpty ? Platform.localHostname : name.trim();
    final safe = base.replaceAll(RegExp(r'[\\/\s]+'), '_');
    return outputDir.isEmpty ? safe : p.join(outputDir, safe);
  }

  /// Au moins une source et un format, et un dossier de sortie.
  bool get isValid =>
      sources.isNotEmpty && formats.isNotEmpty && outputDir.isNotEmpty;

  /// Arguments de la CLI. Sans élévation, `--allow-non-root` rend l'inventaire
  /// partiel au lieu de le refuser.
  List<String> toArgs() {
    final skipped = machineSources.where((s) => !sources.contains(s));
    return [
      'system',
      if (!elevate) '--allow-non-root',
      if (skipped.isNotEmpty) ...['--skip', skipped.join(',')],
      for (final d in scanDirs) ...['--scan-dir', d],
      if (containers) '--containers',
      '--format',
      formats.join(','),
      if (name.trim().isNotEmpty) ...['--name', name.trim()],
      '--output',
      outputBase,
    ];
  }

  /// Programme et arguments à lancer. Avec [elevate], `pkexec` exige un chemin
  /// absolu et vide l'environnement : la langue est passée via `env`.
  ({String? executable, List<String> args}) launch(
    String cli, {
    String? lang,
    String? Function(String)? resolve,
  }) {
    if (!elevate) return (executable: null, args: toArgs());
    final abs = (resolve ?? resolveInPath)(cli) ?? cli;
    return (
      executable: 'pkexec',
      args: [
        '/usr/bin/env',
        if (lang != null && lang.isNotEmpty) 'SBOM_LANG=$lang',
        abs,
        ...toArgs(),
      ],
    );
  }

  /// Ligne de commande équivalente (affichage uniquement).
  String toCommandLine(String cli) {
    final l = launch(cli);
    return [
      if (l.executable != null) l.executable!,
      if (l.executable == null) cli,
      ...l.args,
    ].map((s) => s.contains(' ') ? '"$s"' : s).join(' ');
  }
}

/// Chemin absolu de [cmd] : lui-même s'il l'est déjà, sinon recherche dans PATH.
String? resolveInPath(String cmd) {
  if (p.isAbsolute(cmd)) return cmd;
  final path = Platform.environment['PATH'] ?? '';
  for (final dir in path.split(':')) {
    if (dir.isEmpty) continue;
    final f = File(p.join(dir, cmd));
    if (f.existsSync()) return f.path;
  }
  return null;
}
