/// `system` : SBOM de la machine locale. Seules des sources déterministes
/// (un dossier de projet temporaire) sont activées : l'inventaire réel de la
/// machine varie d'un poste à l'autre.
@TestOn('posix')
library;

import 'dart:convert';
import 'dart:io';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('system_it_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  Future<ProcessResult> cli(List<String> args) => Process.run(
      'dart', ['run', 'bin/sbom_generator.dart', '--lang', 'fr', ...args]);

  final isRoot = Process.runSync('id', ['-u']).stdout.toString().trim() == '0';
  const onlyDisk = [
    '--skip', 'distro,python,npm,maven,gem,go,cargo,flatpak,snap', //
  ];

  void project() {
    Directory('${tmp.path}/projet').createSync();
    File('${tmp.path}/projet/package-lock.json').writeAsStringSync(jsonEncode({
      'lockfileVersion': 3,
      'packages': {
        '': {'name': 'projet', 'version': '1.0.0'},
        'node_modules/left-pad': {'version': '1.3.0'},
      },
    }));
  }

  test('hors root sans --allow-non-root : erreur d\'usage, rien n\'est écrit',
      () async {
    final out = '${tmp.path}/m';
    final r = await cli(['system', '-o', out]);
    expect(r.exitCode, 1, reason: '${r.stdout}${r.stderr}');
    expect(r.stderr, contains('exige les droits root'));
    expect(File('$out.cdx.json').existsSync(), isFalse);
  }, skip: isRoot ? 'exécuté en root' : false);

  test('lockfiles du disque, racine de type device nommée d\'après l\'hôte',
      () async {
    project();
    final out = '${tmp.path}/m';
    final r = await cli([
      'system', '--allow-non-root', ...onlyDisk,
      '--scan-dir', '${tmp.path}/projet', '-o', out, //
    ]);
    expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
    final doc = jsonDecode(File('$out.cdx.json').readAsStringSync()) as Map;
    final root = doc['metadata']['component'] as Map;
    expect(root['type'], 'device');
    expect(root['name'], Platform.localHostname);
    final purls = (doc['components'] as List).map((c) => (c as Map)['purl']);
    expect(purls, contains('pkg:npm/left-pad@1.3.0'));
  });

  test('--name l\'emporte sur le nom d\'hôte', () async {
    project();
    final out = '${tmp.path}/m';
    final r = await cli([
      'system', '--allow-non-root', ...onlyDisk,
      '--scan-dir', '${tmp.path}/projet', '-n', 'Serveur A', '-o', out, //
    ]);
    expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
    final doc = jsonDecode(File('$out.cdx.json').readAsStringSync()) as Map;
    expect(doc['metadata']['component']['name'], 'Serveur A');
  });

  test('--skip inconnu : erreur d\'argument', () async {
    final r = await cli(['system', '--allow-non-root', '--skip', 'bidule']);
    expect(r.exitCode, 1);
    expect(r.stderr, contains('bidule'));
  });

  test('aucune source utile : message clair', () async {
    final r = await cli([
      'system', '--allow-non-root',
      '--skip', 'distro,python,npm,maven,gem,go,cargo,flatpak,snap,disk',
      '-o', '${tmp.path}/vide', //
    ]);
    expect(r.exitCode, isNot(0));
    expect('${r.stdout}${r.stderr}', contains('Aucun'));
  });
}
