import 'dart:io';

import 'host_inventory.dart' show ToolRunner;
import 'i18n.dart';
import 'tool_runner.dart';

/// Moteurs de conteneurs interrogés, dans l'ordre : Podman d'abord, car
/// `docker` y est souvent un simple alias (même stockage, mêmes images).
const containerEngines = ['podman', 'docker'];

/// Compte sous lequel on interroge les moteurs : l'utilisateur courant, ou un
/// autre compte via `runuser` (root seulement). Le stockage rootless d'un
/// compte n'est exploitable proprement que par ce compte.
class EngineAccess {
  /// `null` pour l'utilisateur courant.
  final String? user;
  final int uid;
  final String home;

  const EngineAccess.self()
      : user = null,
        uid = -1,
        home = '';
  const EngineAccess.account(String this.user, this.uid, this.home);

  bool get isSelf => user == null;

  /// Libellé court : vide pour l'utilisateur courant.
  String get label => user ?? '';

  /// Dossier d'exécution du compte, où Podman rootless garde l'état de ses
  /// conteneurs en cours.
  String get runtimeDir => '/run/user/$uid';

  /// Ligne de commande d'un moteur pour ce compte. `runuser -u` n'invoque pas
  /// de shell : les comptes de service en `nologin` fonctionnent.
  List<String> command(String engine, List<String> args) => isSelf
      ? [engine, ...args]
      : [
          'runuser', '-u', user!, '--', //
          'env', 'HOME=$home', 'XDG_RUNTIME_DIR=$runtimeDir',
          engine, ...args,
        ];
}

/// Image du stockage local d'un moteur.
class LocalImage {
  final String engine;
  final EngineAccess access;

  /// Identifiant court de l'image (identique pour toutes ses étiquettes).
  final String id;

  /// Étiquettes `dépôt:tag` ; vide pour une image sans nom.
  final List<String> tags;

  const LocalImage(this.engine, this.id, this.tags,
      {this.access = const EngineAccess.self()});

  /// Nom lisible : première étiquette, sinon l'identifiant.
  String get label => tags.isEmpty ? id : tags.first;
}

/// Conteneur en cours d'exécution.
class RunningContainer {
  final String engine;
  final EngineAccess access;
  final String id;
  final String name;
  final String image;

  const RunningContainer(this.engine, this.id, this.name, this.image,
      {this.access = const EngineAccess.self()});
}

/// Contenu des moteurs d'un compte : images locales et conteneurs qui tournent.
class ContainerScan {
  final EngineAccess access;
  final List<LocalImage> images;
  final List<RunningContainer> running;

  /// Limites de cette lecture (conteneurs en cours inaccessibles…).
  final List<String> warnings;

  const ContainerScan(this.images, this.running,
      {this.access = const EngineAccess.self(), this.warnings = const []});

  bool get isEmpty => images.isEmpty && running.isEmpty;
}

/// Format `{{.ID}}\t{{.Repository}}\t{{.Tag}}` de `<moteur> images`.
/// Les lignes d'une même image (plusieurs étiquettes) sont fusionnées.
List<LocalImage> parseImageList(String output, String engine,
    {EngineAccess access = const EngineAccess.self()}) {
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
  return [
    for (final e in tags.entries)
      LocalImage(engine, e.key, e.value, access: access),
  ];
}

/// Format `{{.ID}}\t{{.Names}}\t{{.Image}}` de `<moteur> ps`.
List<RunningContainer> parseContainerList(String output, String engine,
    {EngineAccess access = const EngineAccess.self()}) {
  final out = <RunningContainer>[];
  for (final line in output.split('\n')) {
    final c = line.split('\t');
    if (c.length < 3 || c[0].trim().isEmpty) continue;
    // Docker sépare plusieurs noms par une virgule : le premier suffit.
    out.add(RunningContainer(
        engine, c[0].trim(), c[1].trim().split(',').first, c[2].trim(),
        access: access));
  }
  return out;
}

/// Nom de fichier sûr dérivé d'une étiquette ou d'un nom de conteneur.
String containerFileName(String s) {
  final safe = s.replaceAll(RegExp(r'[^A-Za-z0-9._-]+'), '_');
  return safe.replaceAll(RegExp(r'^[_.]+|_+$'), '');
}

// ── Comptes ───────────────────────────────────────────────────────────────────

/// Entrée de `/etc/passwd`.
typedef PasswdEntry = ({String name, int uid, String home});

List<PasswdEntry> parsePasswd(String text) {
  final out = <PasswdEntry>[];
  for (final line in text.split('\n')) {
    final c = line.split(':');
    if (c.length < 6 || c[0].isEmpty) continue;
    final uid = int.tryParse(c[2]);
    if (uid == null) continue;
    out.add((name: c[0], uid: uid, home: c[5]));
  }
  return out;
}

/// Dossiers de stockage de conteneurs rootless d'un compte.
const _storageDirs = ['.local/share/containers/storage', '.local/share/docker'];

/// Comptes (hors root et hors compte `nobody`) dont le dossier personnel
/// contient un stockage de conteneurs. Les comptes de service y figurent s'ils
/// font tourner des conteneurs.
List<EngineAccess> discoverContainerAccounts(
  String passwdText, {
  bool Function(String path)? exists,
}) {
  final has = exists ?? (p) => Directory(p).existsSync();
  final out = <EngineAccess>[];
  for (final e in parsePasswd(passwdText)) {
    if (e.uid == 0 || e.uid >= 65534 || e.home.isEmpty) continue;
    if (_storageDirs.any((d) => has('${e.home}/$d'))) {
      out.add(EngineAccess.account(e.name, e.uid, e.home));
    }
  }
  return out..sort((a, b) => a.user!.compareTo(b.user!));
}

// ── Lecture des moteurs ──────────────────────────────────────────────────────

/// Images locales et conteneurs en cours de tous les moteurs d'un compte. Une
/// image ou un conteneur vu par plusieurs moteurs n'est retenu qu'une fois
/// (la première apparition l'emporte).
Future<ContainerScan> listContainers({
  EngineAccess access = const EngineAccess.self(),
  ToolRunner? run,
  bool Function(String path)? exists,
}) async {
  final exec = run ?? runTool;
  Future<ProcessResult> call(String engine, List<String> args) {
    final c = access.command(engine, args);
    return exec(c.first, c.skip(1).toList());
  }

  final images = <LocalImage>[];
  final running = <RunningContainer>[];
  final warnings = <String>[];
  final seenImages = <String>{};
  final seenContainers = <String>{};

  // Podman rootless garde l'état de ses conteneurs en cours dans le dossier
  // d'exécution du compte : sans session ni `linger`, il n'existe pas.
  final canSeeRunning = access.isSelf ||
      (exists ?? (p) => Directory(p).existsSync())(access.runtimeDir);
  if (!canSeeRunning) {
    warnings.add(tr(
        '{user} : {dir} absent (pas de session) — conteneurs en cours non visibles',
        {'user': access.user, 'dir': access.runtimeDir}));
  }

  for (final engine in containerEngines) {
    final v = await call(engine, ['--version']);
    if (v.exitCode != 0) continue;
    final im = await call(
        engine, ['images', '--format', '{{.ID}}\t{{.Repository}}\t{{.Tag}}']);
    if (im.exitCode == 0) {
      for (final i in parseImageList('${im.stdout}', engine, access: access)) {
        if (seenImages.add(i.id)) images.add(i);
      }
    }
    if (!canSeeRunning) continue;
    final ps = await call(
        engine, ['ps', '--format', '{{.ID}}\t{{.Names}}\t{{.Image}}']);
    if (ps.exitCode == 0) {
      for (final c
          in parseContainerList('${ps.stdout}', engine, access: access)) {
        if (seenContainers.add(c.id)) running.add(c);
      }
    }
  }
  return ContainerScan(images, running, access: access, warnings: warnings);
}

/// Contenu des moteurs de l'utilisateur courant et, quand [allAccounts] est
/// vrai (root), de chaque compte ayant un stockage de conteneurs.
/// `runuser` absent : seul le compte courant est lu, avec un avertissement.
Future<List<ContainerScan>> listAllContainers({
  bool allAccounts = false,
  String passwdPath = '/etc/passwd',
  ToolRunner? run,
  bool Function(String path)? exists,
}) async {
  final scans = [await listContainers(run: run, exists: exists)];
  if (!allAccounts) return scans;
  final passwd = File(passwdPath);
  if (!passwd.existsSync()) return scans;
  final accounts =
      discoverContainerAccounts(passwd.readAsStringSync(), exists: exists);
  if (accounts.isEmpty) return scans;
  final ru = await (run ?? runTool)('runuser', ['--version']);
  if (ru.exitCode != 0) {
    return [
      ContainerScan(scans.first.images, scans.first.running, warnings: [
        ...scans.first.warnings,
        tr('runuser introuvable : les conteneurs des autres comptes ({users}) ne sont pas lus',
            {'users': accounts.map((a) => a.user).join(', ')}),
      ]),
    ];
  }
  for (final a in accounts) {
    scans.add(await listContainers(access: a, run: run, exists: exists));
  }
  return scans;
}

// ── Enregistrement et export ─────────────────────────────────────────────────

/// Écrit la sortie standard de [command] dans [path]. Renvoie le code retour
/// et la dernière ligne d'erreur.
typedef StreamRunner = Future<({int exitCode, String error})> Function(
    List<String> command, String path);

Future<({int exitCode, String error})> streamToFile(
    List<String> command, String path) async {
  final out = File(path).openWrite();
  try {
    final p = await Process.start(command.first, command.skip(1).toList());
    final err = p.stderr
        .transform(const SystemEncoding().decoder)
        .join()
        .catchError((_) => '');
    await out.addStream(p.stdout);
    final code = await p.exitCode;
    final lines = (await err).trim().split('\n');
    return (exitCode: code, error: lines.isEmpty ? '' : lines.last);
  } on ProcessException catch (e) {
    return (exitCode: 127, error: e.message);
  } finally {
    await out.close();
  }
}

/// Enregistre l'image [image] dans l'archive [tarPath] (docker-archive), en
/// lisant la sortie standard du moteur : aucun droit d'écriture du compte
/// propriétaire dans le dossier de destination n'est nécessaire.
/// Renvoie le message d'erreur, ou `null` en cas de succès.
Future<String?> saveImage(LocalImage image, String tarPath,
    {StreamRunner? stream}) async {
  final r = await (stream ?? streamToFile)(
      image.access.command(image.engine, ['save', image.id]), tarPath);
  if (r.exitCode == 0 && File(tarPath).lengthSync() > 0) return null;
  return r.error.isEmpty ? 'code ${r.exitCode}' : r.error;
}

/// Extrait le système de fichiers du conteneur [c] dans [dest]. Hors root,
/// les fichiers spéciaux (`/dev`) ne peuvent pas être créés : seul le contenu
/// utile est extrait. Renvoie le message d'erreur, ou `null` en cas de succès.
Future<String?> exportContainerRootfs(RunningContainer c, Directory dest,
    {ToolRunner? run, StreamRunner? stream}) async {
  final tar = '${dest.path}/rootfs.tar';
  final e = await (stream ?? streamToFile)(
      c.access.command(c.engine, ['export', c.id]), tar);
  if (e.exitCode != 0 || File(tar).lengthSync() == 0) {
    return e.error.isEmpty ? 'code ${e.exitCode}' : e.error;
  }
  final root = Directory('${dest.path}/rootfs')..createSync();
  // Les conteneurs sont des données non fiables : pas de propriétaires ni de
  // droits repris du conteneur, pas de nœuds de périphériques.
  final x = await (run ?? runTool)('tar', [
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
