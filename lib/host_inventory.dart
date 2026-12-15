import 'dart:convert';
import 'dart:io';

import 'hash_utils.dart';
import 'i18n.dart';
import 'models.dart';
import 'oci_parser.dart';
import 'tool_runner.dart';

/// Sources inventoriées par la sous-commande `system`, dans l'ordre d'exécution.
const hostSources = [
  'distro', // RPM, dpkg, APK
  'python',
  'npm',
  'maven', // JAR
  'gem',
  'go',
  'cargo',
  'flatpak',
  'snap',
  'binaries', // exécutables ELF installés hors gestionnaire de paquets
  'disk', // lockfiles et manifestes de projets
];

/// Résultat de l'inventaire de la machine.
class HostScan {
  final String hostname;
  final OsInfo? os;
  final List<Package> packages;

  /// Manifestes et lockfiles de projets trouvés sur le disque : ils sont
  /// analysés par les parseurs habituels de `--input`.
  final List<String> manifestFiles;
  final List<String> warnings;

  const HostScan({
    required this.hostname,
    required this.os,
    required this.packages,
    required this.manifestFiles,
    required this.warnings,
  });
}

typedef ToolRunner = Future<ProcessResult> Function(
    String executable, List<String> arguments);

// ── Lecture des sorties d'outils (fonctions pures) ───────────────────────────

/// `/etc/os-release` → [OsInfo] ; `null` sans `ID`.
OsInfo? parseOsRelease(String text) {
  final f = <String, String>{};
  for (final raw in text.split('\n')) {
    final line = raw.trim();
    final eq = line.indexOf('=');
    if (line.startsWith('#') || eq <= 0) continue;
    var v = line.substring(eq + 1).trim();
    if (v.length >= 2 &&
        (v.startsWith('"') && v.endsWith('"') ||
            v.startsWith("'") && v.endsWith("'"))) {
      v = v.substring(1, v.length - 1);
    }
    f[line.substring(0, eq)] = v;
  }
  final id = f['ID'];
  if (id == null || id.isEmpty) return null;
  return OsInfo(
    id: id,
    version: f['VERSION_ID'] ?? f['BUILD_ID'] ?? '',
    prettyName: f['PRETTY_NAME'],
    cpe: f['CPE_NAME'],
  );
}

WheelPackage _pkg(String type, String name, String version,
        {String license = '',
        String url = '',
        String summary = '',
        String vendor = '',
        String arch = 'any'}) =>
    WheelPackage(
      name: name,
      version: version,
      license: license,
      url: url,
      summary: summary,
      vendor: vendor,
      arch: arch,
      sourceRef: 'host',
      requires: const [],
      provides: [name],
      packageType: type,
    );

/// Un fichier `specifications/<nom>-<version>.gemspec` d'un gem installé.
/// Le nom de fichier donne nom et version (plateforme exclue) ; la licence et
/// la page d'accueil se lisent dans le contenu Ruby.
WheelPackage? parseGemspec(String fileName, String content) {
  final m =
      RegExp(r'^(.+?)-(\d[^-]*)(?:-[A-Za-z].*)?\.gemspec$').firstMatch(fileName);
  if (m == null) return null;
  String? field(String key) =>
      RegExp('\\.$key = "([^"]*)"').firstMatch(content)?.group(1);
  final licenses =
      RegExp(r'\.licenses? = \[([^\]]*)\]').firstMatch(content)?.group(1) ?? '';
  final license = RegExp(r'"([^"]+)"')
      .allMatches(licenses)
      .map((l) => l.group(1)!)
      .join(' OR ');
  return _pkg('gem', m.group(1)!, m.group(2)!,
      license: license,
      url: field('homepage') ?? '',
      summary: field('summary') ?? '');
}

/// `~/.cargo/.crates2.json` : binaires installés par `cargo install`.
List<WheelPackage> parseCargoCrates2(String json) {
  final Object? data;
  try {
    data = jsonDecode(json);
  } on FormatException {
    return [];
  }
  final installs = data is Map ? data['installs'] : null;
  if (installs is! Map) return [];
  final out = <WheelPackage>[];
  // Clés : « nom version (source) ». Les dépôts git/chemin n'ont pas de
  // version publiée sur crates.io : seules les sources « registry » comptent.
  final key = RegExp(r'^(\S+) (\S+) \(registry\+');
  for (final k in installs.keys) {
    final m = key.firstMatch('$k');
    if (m == null) continue;
    out.add(_pkg('cargo', m.group(1)!, m.group(2)!,
        url: 'https://crates.io/crates/${m.group(1)}'));
  }
  return out;
}

/// Sortie de `go version -m <binaire>` : modules compilés dans le binaire.
List<WheelPackage> parseGoVersionM(String output) {
  final out = <WheelPackage>[];
  final seen = <String>{};
  for (final line in output.split('\n')) {
    final parts = line.trim().split(RegExp(r'\s+'));
    // « dep  <module>  <version>  h1:… » ; un `=>` précède un remplacement.
    if (parts.length < 3 || parts.first != 'dep') continue;
    final module = parts[1];
    final version = parts[2];
    if (version == '(devel)' || !seen.add('$module@$version')) continue;
    out.add(_pkg('golang', module, version));
  }
  return out;
}

/// `flatpak list --columns=application,version,branch,arch,origin`.
List<WheelPackage> parseFlatpakList(String output) {
  final out = <WheelPackage>[];
  for (final line in output.split('\n')) {
    final c = line.split('\t');
    if (c.length < 2 || c[0].trim().isEmpty) continue;
    if (c[0].trim() == 'Application ID' || c[0].trim() == 'Application') {
      continue;
    }
    final version = c[1].trim().isNotEmpty
        ? c[1].trim()
        : (c.length > 2 ? c[2].trim() : '');
    out.add(_pkg('flatpak', c[0].trim(), version,
        arch: c.length > 3 && c[3].trim().isNotEmpty ? c[3].trim() : 'any',
        vendor: c.length > 4 ? c[4].trim() : ''));
  }
  return out;
}

/// `snap list` : `Name Version Rev Tracking Publisher Notes`.
List<WheelPackage> parseSnapList(String output) {
  final out = <WheelPackage>[];
  for (final line in output.split('\n').skip(1)) {
    final c = line.trim().split(RegExp(r'\s+'));
    if (c.length < 2 || c[0].isEmpty) continue;
    out.add(_pkg('snap', c[0], c[1],
        vendor: c.length > 4 && c[4] != '-' ? c[4] : ''));
  }
  return out;
}

// ── Manifestes et lockfiles de projets sur le disque ─────────────────────────

/// Dossiers jamais parcourus : pseudo-systèmes de fichiers et stockages
/// de conteneurs (déjà couverts par `--image`).
const _skipPrefixes = [
  '/proc',
  '/sys',
  '/dev',
  '/run',
  '/var/lib/docker',
  '/var/lib/containers',
  '/var/lib/flatpak',
  '/snap',
];

/// Noms de dossiers ignorés partout : sans manifeste de projet utile, ou déjà
/// couverts par l'analyse des paquets installés.
const _skipNames = {'.git', 'node_modules', '__pycache__', '.cache'};

/// Fichiers de [roots] reconnus par [isManifest], liens symboliques exclus.
/// Un dossier illisible est signalé dans [warnings] sans interrompre le
/// parcours.
Future<List<String>> findHostManifests(
  List<String> roots,
  bool Function(String path) isManifest,
  List<String> warnings,
) async {
  final found = <String>{};
  final pending = <String>[...roots];
  final done = <String>{};
  while (pending.isNotEmpty) {
    final dir = pending.removeLast();
    if (!done.add(dir)) continue;
    if (_skipPrefixes.any((p) => dir == p || dir.startsWith('$p/'))) continue;
    try {
      await for (final e in Directory(dir).list(followLinks: false)) {
        final name = e.path.split('/').last;
        if (e is Directory) {
          if (!_skipNames.contains(name)) pending.add(e.path);
        } else if (e is File && isManifest(e.path)) {
          found.add(e.path);
        }
      }
    } on FileSystemException {
      warnings.add(tr('dossier illisible ignoré : {dir}', {'dir': dir}));
    }
  }
  return found.toList()..sort();
}

// ── Orchestration ────────────────────────────────────────────────────────────

/// Racines parcourues par défaut pour les projets et les JAR.
List<String> defaultHostScanDirs({String? home, bool isRoot = false}) => [
      '/usr',
      '/opt',
      '/srv',
      '/var/www',
      if (isRoot && home != null && home.isNotEmpty) home,
    ];

/// Au-delà, hacher un binaire coûte plus qu'il n'apporte.
const _maxHashedBinary = 256 * 1024 * 1024;

/// Vrai si le fichier commence par la signature ELF (`\x7fELF`).
bool _isElf(File f) {
  try {
    final raf = f.openSync();
    try {
      return raf.readSync(4).join(',') == '127,69,76,70';
    } finally {
      raf.closeSync();
    }
  } on FileSystemException {
    return false;
  }
}

class HostInventory {
  /// Sources à ignorer (voir [hostSources]).
  final Set<String> skip;

  /// Racines des recherches de projets, JAR, paquets Python et npm.
  final List<String> scanDirs;
  final bool verbose;

  /// Préfixe de la racine du système (tests : faux rootfs). Vide = `/`.
  final String rootDir;
  final ToolRunner run;
  final String hostname;
  final String? home;
  final bool Function(String path) isManifest;

  /// Référence portée par les composants (`host:<nom>` par défaut).
  final String? ref;

  HostInventory({
    this.skip = const {},
    required this.scanDirs,
    this.verbose = false,
    this.rootDir = '',
    ToolRunner? run,
    String? hostname,
    this.home,
    required this.isManifest,
    this.ref,
  })  : run = run ?? runTool,
        hostname = hostname ?? Platform.localHostname;

  String get _hostRef => ref ?? 'host:$hostname';

  Future<HostScan> collect() async {
    final warnings = <String>[];
    final packages = <Package>[];
    void log(String msg) {
      if (verbose) stderr.writeln('  · $msg');
    }

    // Une source qui échoue ne doit pas faire perdre les autres.
    Future<void> source(
        String name, Future<List<Package>> Function() job) async {
      if (!want(name)) return;
      try {
        final found = await job();
        log('$name : ${found.length}');
        packages.addAll(found);
      } catch (e) {
        warnings
            .add(tr('source {name} en échec : {e}', {'name': name, 'e': e}));
      }
    }

    final os = await _readOs();
    final parser = OciParser();

    await source(
        'distro', () => parser.scanHostDistro(_hostRef, rootDir: rootDir));

    final pyRoots = {...scanDirs, ...await _pythonDirs()}.toList();
    await source(
        'python',
        () => parser.scanHostLanguages(_hostRef, pyRoots,
            maven: false, npm: false, verbose: verbose));
    final npmRoots = {...scanDirs, ...await _npmDirs()}.toList();
    await source(
        'npm',
        () => parser.scanHostLanguages(_hostRef, npmRoots,
            maven: false, python: false, verbose: verbose));
    await source(
        'maven',
        () => parser.scanHostLanguages(_hostRef, scanDirs,
            python: false, npm: false, verbose: verbose));

    await source('gem', _gems);
    await source('go', _goBinaries);
    await source('cargo', _cargo);
    await source(
        'flatpak',
        () => _fromTool(
            'flatpak',
            ['list', '--columns=application,version,branch,arch,origin'],
            parseFlatpakList));
    await source('snap', () => _fromTool('snap', ['list'], parseSnapList));
    await source('binaries', _binaries);

    var manifests = <String>[];
    if (want('disk')) {
      manifests = await findHostManifests(scanDirs, isManifest, warnings);
      log('disk : ${manifests.length} fichier(s) de projet');
    }

    return HostScan(
      hostname: hostname,
      os: os,
      packages: packages,
      manifestFiles: manifests,
      warnings: warnings,
    );
  }

  Future<OsInfo?> _readOs() async {
    for (final p in ['/etc/os-release', '/usr/lib/os-release']) {
      final f = File('$rootDir$p');
      if (f.existsSync()) return parseOsRelease(f.readAsStringSync());
    }
    return null;
  }

  /// Sortie d'un outil, ou liste vide s'il est absent ou échoue.
  Future<List<Package>> _fromTool(String tool, List<String> args,
      List<Package> Function(String) parse) async {
    final r = await run(tool, args);
    return r.exitCode == 0 ? parse('${r.stdout}') : const [];
  }

  Future<List<String>> _pythonDirs() async {
    // Hors machine locale (rootfs de conteneur), les outils de l'hôte ne
    // décrivent pas les dossiers à parcourir.
    if (!want('python') || rootDir.isNotEmpty) return const [];
    final r = await run('python3', [
      '-c',
      'import site,sysconfig,json;'
          'print(json.dumps([sysconfig.get_paths()["purelib"],'
          'sysconfig.get_paths()["platlib"],site.getusersitepackages()]))',
    ]);
    if (r.exitCode != 0) return const [];
    try {
      return [for (final d in jsonDecode('${r.stdout}'.trim()) as List) '$d']
          .where((d) => Directory(d).existsSync())
          .toList();
    } on FormatException {
      return const [];
    }
  }

  Future<List<String>> _npmDirs() async {
    if (!want('npm') || rootDir.isNotEmpty) return const [];
    final r = await run('npm', ['root', '-g']);
    final dir = '${r.stdout}'.trim();
    return r.exitCode == 0 && dir.isNotEmpty && Directory(dir).existsSync()
        ? [dir]
        : const [];
  }

  bool want(String s) => !skip.contains(s);

  Future<List<Package>> _gems() async {
    final r = await run('gem', ['env', 'gempath']);
    if (r.exitCode != 0) return const [];
    final out = <Package>[];
    final seen = <String>{};
    for (final dir in '${r.stdout}'.trim().split(':')) {
      final specs = Directory('$dir/specifications');
      if (!specs.existsSync()) continue;
      for (final f in specs.listSync().whereType<File>()) {
        if (!f.path.endsWith('.gemspec')) continue;
        final p = parseGemspec(f.path.split('/').last, f.readAsStringSync());
        if (p != null && seen.add('${p.name}@${p.version}')) out.add(p);
      }
    }
    return out;
  }

  Future<List<Package>> _goBinaries() async {
    final r = await run('go', ['env', 'GOPATH']);
    if (r.exitCode != 0) return const [];
    final out = <Package>[];
    final seen = <String>{};
    for (final gopath in '${r.stdout}'.trim().split(':')) {
      final bin = Directory('$gopath/bin');
      if (gopath.isEmpty || !bin.existsSync()) continue;
      for (final f in bin.listSync().whereType<File>()) {
        final v = await run('go', ['version', '-m', f.path]);
        if (v.exitCode != 0) continue; // pas un binaire Go
        for (final p in parseGoVersionM('${v.stdout}')) {
          if (seen.add('${p.name}@${p.version}')) out.add(p);
        }
      }
    }
    return out;
  }

  /// Exécutables ELF posés à la main (`/usr/local`, `~/.local/bin`, `~/bin`) :
  /// ni rpm ni dpkg ne les connaissent, aucun SBOM ne les verrait sinon.
  /// Seul le condensat les identifie — on n'exécute jamais un binaire inconnu
  /// pour lui demander sa version. Les modules d'un binaire Go sont lus en plus.
  Future<List<Package>> _binaries() async {
    final dirs = [
      '/usr/local/bin',
      '/usr/local/sbin',
      if (home != null && home!.isNotEmpty) ...['$home/.local/bin', '$home/bin'],
    ];
    final out = <Package>[];
    final seen = <String>{};
    for (final dir in dirs) {
      final d = Directory(dir);
      if (!d.existsSync()) continue;
      final List<FileSystemEntity> entries;
      try {
        entries = d.listSync(followLinks: false);
      } on FileSystemException {
        continue;
      }
      for (final f in entries.whereType<File>()) {
        if (!_isElf(f)) continue;
        final name = f.path.split('/').last;
        final hashes = f.lengthSync() > _maxHashedBinary
            ? const <PackageHash>[]
            : hashLocalFile(f.path);
        final bin = WheelPackage(
          name: name,
          version: '',
          license: '',
          url: '',
          summary: tr('Binaire hors gestionnaire de paquets : {path}',
              {'path': f.path}),
          vendor: '',
          arch: 'any',
          sourceRef: 'host',
          hashes: hashes,
          requires: const [],
          provides: [name],
          packageType: 'generic',
        );
        if (seen.add(bin.bomRef)) out.add(bin);
        final v = await run('go', ['version', '-m', f.path]);
        if (v.exitCode != 0) continue; // pas un binaire Go (ou go absent)
        for (final p in parseGoVersionM('${v.stdout}')) {
          if (seen.add('${p.name}@${p.version}')) out.add(p);
        }
      }
    }
    return out;
  }

  Future<List<Package>> _cargo() async {
    final cargoHome = Platform.environment['CARGO_HOME'] ??
        (home != null ? '$home/.cargo' : null);
    if (cargoHome == null) return const [];
    final f = File('$cargoHome/.crates2.json');
    return f.existsSync() ? parseCargoCrates2(f.readAsStringSync()) : const [];
  }
}

/// Vrai si l'utilisateur courant est root (`id -u` = 0).
Future<bool> isRootUser({ToolRunner? run}) async {
  final r = await (run ?? runTool)('id', ['-u']);
  return r.exitCode == 0 && '${r.stdout}'.trim() == '0';
}
