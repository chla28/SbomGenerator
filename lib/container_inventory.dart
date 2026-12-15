import 'dart:io';

import 'host_inventory.dart' show ToolRunner;
import 'tool_runner.dart';

/// Moteurs de conteneurs interrogés, dans l'ordre : Podman d'abord, car
/// `docker` y est souvent un simple alias (même stockage, mêmes images).
const containerEngines = ['podman', 'docker'];

/// Image du stockage local d'un moteur.
class LocalImage {
  final String engine;

  /// Identifiant court de l'image (identique pour toutes ses étiquettes).
  final String id;

  /// Étiquettes `dépôt:tag` ; vide pour une image sans nom.
  final List<String> tags;

  const LocalImage(this.engine, this.id, this.tags);

  /// Nom lisible : première étiquette, sinon l'identifiant.
  String get label => tags.isEmpty ? id : tags.first;
}

/// Conteneur en cours d'exécution.
class RunningContainer {
  final String engine;
  final String id;
  final String name;
  final String image;

  const RunningContainer(this.engine, this.id, this.name, this.image);
}

/// Contenu des moteurs : images locales et conteneurs qui tournent.
class ContainerScan {
  final List<LocalImage> images;
  final List<RunningContainer> running;
  const ContainerScan(this.images, this.running);

  bool get isEmpty => images.isEmpty && running.isEmpty;
}

/// Format `{{.ID}}\t{{.Repository}}\t{{.Tag}}` de `<moteur> images`.
/// Les lignes d'une même image (plusieurs étiquettes) sont fusionnées.
List<LocalImage> parseImageList(String output, String engine) {
  final tags = <String, List<String>>{};
  for (final line in output.split('\n')) {
    final c = line.split('\t');
    if (c.length < 3 || c[0].trim().isEmpty) continue;
    final id = c[0].trim();
    final list = tags.putIfAbsent(id, () => []);
    final repo = c[1].trim();
    final tag = c[2].trim();
    // Une image sans nom s'affiche `<none>` ; on ne garde que les vrais noms.
    if (repo.isNotEmpty && repo != '<none>' && tag != '<none>') {
      list.add('$repo:$tag');
    }
  }
  return [for (final e in tags.entries) LocalImage(engine, e.key, e.value)];
}

/// Format `{{.ID}}\t{{.Names}}\t{{.Image}}` de `<moteur> ps`.
List<RunningContainer> parseContainerList(String output, String engine) {
  final out = <RunningContainer>[];
  for (final line in output.split('\n')) {
    final c = line.split('\t');
    if (c.length < 3 || c[0].trim().isEmpty) continue;
    // Docker sépare plusieurs noms par une virgule : le premier suffit.
    out.add(RunningContainer(
        engine, c[0].trim(), c[1].trim().split(',').first, c[2].trim()));
  }
  return out;
}

/// Nom de fichier sûr dérivé d'une étiquette ou d'un nom de conteneur.
String containerFileName(String s) {
  final safe = s.replaceAll(RegExp(r'[^A-Za-z0-9._-]+'), '_');
  return safe.replaceAll(RegExp(r'^[_.]+|_+$'), '');
}

/// Images locales et conteneurs en cours de tous les moteurs présents. Une
/// image ou un conteneur vu par plusieurs moteurs n'est retenu qu'une fois
/// (la première apparition l'emporte).
Future<ContainerScan> listContainers({ToolRunner? run}) async {
  final exec = run ?? runTool;
  final images = <LocalImage>[];
  final running = <RunningContainer>[];
  final seenImages = <String>{};
  final seenContainers = <String>{};
  for (final engine in containerEngines) {
    final v = await exec(engine, ['--version']);
    if (v.exitCode != 0) continue;
    final im = await exec(engine,
        ['images', '--format', '{{.ID}}\t{{.Repository}}\t{{.Tag}}']);
    if (im.exitCode == 0) {
      for (final i in parseImageList('${im.stdout}', engine)) {
        if (seenImages.add(i.id)) images.add(i);
      }
    }
    final ps = await exec(
        engine, ['ps', '--format', '{{.ID}}\t{{.Names}}\t{{.Image}}']);
    if (ps.exitCode == 0) {
      for (final c in parseContainerList('${ps.stdout}', engine)) {
        if (seenContainers.add(c.id)) running.add(c);
      }
    }
  }
  return ContainerScan(images, running);
}

/// Enregistre l'image [image] dans l'archive [tarPath] (docker-archive).
/// Renvoie le message d'erreur, ou `null` en cas de succès.
Future<String?> saveImage(LocalImage image, String tarPath,
    {ToolRunner? run}) async {
  final r = await (run ?? runTool)(
      image.engine, ['save', '-o', tarPath, image.id]);
  if (r.exitCode == 0 && File(tarPath).existsSync()) return null;
  return '${r.stderr}'.trim().split('\n').last;
}

/// Extrait le système de fichiers du conteneur [c] dans [dest]. Hors root,
/// les fichiers spéciaux (`/dev`) ne peuvent pas être créés : seul le contenu
/// utile est extrait. Renvoie le message d'erreur, ou `null` en cas de succès.
Future<String?> exportContainerRootfs(RunningContainer c, Directory dest,
    {ToolRunner? run}) async {
  final exec = run ?? runTool;
  final tar = '${dest.path}/rootfs.tar';
  final e = await exec(c.engine, ['export', '-o', tar, c.id]);
  if (e.exitCode != 0 || !File(tar).existsSync()) {
    return '${e.stderr}'.trim().split('\n').last;
  }
  final root = Directory('${dest.path}/rootfs')..createSync();
  // Les conteneurs sont des données non fiables : pas de propriétaires ni de
  // droits repris du conteneur, pas de nœuds de périphériques.
  final x = await exec('tar', [
    '-xf', tar, '-C', root.path, //
    '--no-same-owner', '--no-same-permissions',
    '--exclude=dev/*', '--exclude=./dev/*',
  ]);
  File(tar).deleteSync();
  // Un code non nul sur des fichiers spéciaux n'empêche pas d'exploiter le reste.
  if (x.exitCode != 0 && root.listSync().isEmpty) {
    return '${x.stderr}'.trim().split('\n').last;
  }
  return null;
}
