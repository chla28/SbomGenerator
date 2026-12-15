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

  group('--containers', () {
    // Faux podman : aucune image, un conteneur « demo » dont l'export est un
    // petit système Debian. Faux docker absent, pour ne pas atteindre le vrai.
    late String bin;
    setUp(() {
      final fixture = Directory('${tmp.path}/fixture')..createSync();
      File('${fixture.path}/etc/os-release')
        ..createSync(recursive: true)
        ..writeAsStringSync('ID=debian\nVERSION_ID=12\n');
      File('${fixture.path}/var/lib/dpkg/status')
        ..createSync(recursive: true)
        ..writeAsStringSync(
            'Package: curl\nStatus: install ok installed\nVersion: 8.0\n'
            'Architecture: amd64\nDescription: curl\n\n');
      bin = '${tmp.path}/bin';
      Directory(bin).createSync();
      File('$bin/podman').writeAsStringSync("""#!/bin/sh
case "\$1" in
  --version) echo podman ;;
  images) ;;
  ps) printf 'abc123\\tdemo\\tlocalhost/demo:1\\n' ;;
  export) tar -cf "\$3" -C '${fixture.path}' . ;;
esac
""");
      File('$bin/docker').writeAsStringSync('#!/bin/sh\nexit 127\n');
      for (final f in ['podman', 'docker']) {
        Process.runSync('chmod', ['+x', '$bin/$f']);
      }
    });

    Future<ProcessResult> withFakeEngines(List<String> args) => Process.run(
          'dart',
          ['run', 'bin/sbom_generator.dart', '--lang', 'fr', ...args],
          environment: {
            'PATH':
                '$bin:${File(Platform.resolvedExecutable).parent.path}:/usr/bin:/bin',
          },
        );

    test('conteneur en cours : un SBOM écrit à côté de celui de l\'hôte',
        () async {
      project();
      final out = '${tmp.path}/m';
      final r = await withFakeEngines([
        'system', '--allow-non-root', ...onlyDisk, '--containers',
        '--scan-dir', '${tmp.path}/projet', '-o', out, //
      ]);
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, contains('1 conteneur(s) en cours'));
      final doc =
          jsonDecode(File('$out.container-demo.cdx.json').readAsStringSync())
              as Map;
      expect(doc['metadata']['component']['name'], 'demo');
      expect(doc['metadata']['component']['type'], 'container');
      final purls = (doc['components'] as List).map((c) => (c as Map)['purl']);
      expect(purls, contains(startsWith('pkg:deb/curl@8.0')));
      // Le SBOM de l'hôte reste distinct et ne contient pas le conteneur.
      final host = jsonDecode(File('$out.cdx.json').readAsStringSync()) as Map;
      expect(host['metadata']['component']['type'], 'device');
      expect((host['components'] as List).map((c) => (c as Map)['purl']),
          isNot(contains(startsWith('pkg:deb/curl'))));
    });

    test('aucun moteur : message, SBOM de l\'hôte écrit', () async {
      project();
      File('$bin/podman').writeAsStringSync('#!/bin/sh\nexit 127\n');
      final out = '${tmp.path}/m';
      final r = await withFakeEngines([
        'system', '--allow-non-root', ...onlyDisk, '--containers',
        '--scan-dir', '${tmp.path}/projet', '-o', out, //
      ]);
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, contains('Aucune image ni conteneur'));
      expect(File('$out.cdx.json').existsSync(), isTrue);
    });

    test('--containers sans system : erreur', () async {
      final r = await cli(['--containers', '-i', '/dev/null']);
      expect(r.exitCode, 1);
      expect(r.stderr, contains('--containers'));
    });
  });
}
