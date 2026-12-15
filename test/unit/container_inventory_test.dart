@TestOn('posix')
library;

import 'dart:io';

import 'package:sbom_generator/container_inventory.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('ctr_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  group('lecture des listes', () {
    test('images : étiquettes fusionnées, sans nom → identifiant', () {
      final imgs = parseImageList(
          'aaa111\tlocalhost/web\t0.6.2\n'
              'aaa111\tlocalhost/web\tlatest\n'
              'bbb222\t<none>\t<none>\n'
              '\n'
              'ccc333\tregistry.example/app\t1.0\n',
          'podman');
      expect(imgs.map((i) => i.id), ['aaa111', 'bbb222', 'ccc333']);
      expect(imgs.first.tags, ['localhost/web:0.6.2', 'localhost/web:latest']);
      expect(imgs.first.label, 'localhost/web:0.6.2');
      expect(imgs[1].tags, isEmpty);
      expect(imgs[1].label, 'bbb222');
    });

    test('conteneurs : premier nom, lignes incomplètes ignorées', () {
      final cs = parseContainerList(
          'id1\tweb,autre\tlocalhost/web:1\nincomplet\nid2\tdb\tpostgres:16\n',
          'docker');
      expect(cs.map((c) => '${c.id}/${c.name}/${c.image}'),
          ['id1/web/localhost/web:1', 'id2/db/postgres:16']);
      expect(cs.first.engine, 'docker');
    });

    test('nom de fichier sûr', () {
      expect(containerFileName('localhost/web:0.6.2'), 'localhost_web_0.6.2');
      expect(containerFileName('../../etc/passwd'), 'etc_passwd');
      expect(containerFileName('ab cd'), 'ab_cd');
    });
  });

  group('listContainers', () {
    test('moteurs absents : rien', () async {
      final scan = await listContainers(
          run: (e, a) async => ProcessResult(0, 127, '', 'absent'));
      expect(scan.isEmpty, isTrue);
    });

    test(
        'un moteur partagé (docker alias de podman) n\'est compté qu\'une fois',
        () async {
      final scan = await listContainers(run: (engine, args) async {
        if (args.first == '--version') return ProcessResult(0, 0, engine, '');
        if (args.first == 'images') {
          return ProcessResult(0, 0, 'aaa\tr/web\t1\n', '');
        }
        return ProcessResult(0, 0, 'c1\tweb\tr/web:1\n', '');
      });
      expect(scan.images, hasLength(1));
      expect(scan.images.single.engine, 'podman');
      expect(scan.running, hasLength(1));
      expect(scan.running.single.engine, 'podman');
    });

    test('une commande en échec ne masque pas le reste', () async {
      final scan = await listContainers(run: (engine, args) async {
        if (engine == 'docker') return ProcessResult(0, 127, '', '');
        if (args.first == '--version') return ProcessResult(0, 0, 'p', '');
        if (args.first == 'images') return ProcessResult(0, 1, '', 'erreur');
        return ProcessResult(0, 0, 'c1\tweb\timg\n', '');
      });
      expect(scan.images, isEmpty);
      expect(scan.running, hasLength(1));
    });
  });

  group('exportContainerRootfs', () {
    // Faux moteur : `export` crée une archive d'un petit système de fichiers ;
    // `tar` est le vrai.
    Future<ProcessResult> engine(String exe, List<String> args) async {
      if (exe == 'tar') return Process.run('tar', args);
      final src = Directory('${tmp.path}/src')..createSync(recursive: true);
      File('${src.path}/etc/os-release')
        ..createSync(recursive: true)
        ..writeAsStringSync('ID=alpine\n');
      Directory('${src.path}/dev').createSync();
      File('${src.path}/dev/fichier').writeAsStringSync('x');
      return Process.run('tar', ['-cf', args[2], '-C', src.path, '.']);
    }

    test('extrait le contenu sauf /dev', () async {
      final dest = Directory('${tmp.path}/work')..createSync();
      final err = await exportContainerRootfs(
          const RunningContainer('podman', 'c1', 'web', 'img'), dest,
          run: engine);
      expect(err, isNull);
      expect(File('${dest.path}/rootfs/etc/os-release').existsSync(), isTrue);
      expect(File('${dest.path}/rootfs/dev/fichier').existsSync(), isFalse);
      expect(File('${dest.path}/rootfs.tar').existsSync(), isFalse);
    });

    test('export en échec : message d\'erreur', () async {
      final dest = Directory('${tmp.path}/work2')..createSync();
      final err = await exportContainerRootfs(
          const RunningContainer('podman', 'c1', 'web', 'img'), dest,
          run: (e, a) async => ProcessResult(0, 125, '', 'no such container'));
      expect(err, 'no such container');
    });
  });

  test('saveImage : succès si l\'archive existe', () async {
    final tar = '${tmp.path}/i.tar';
    expect(
        await saveImage(const LocalImage('podman', 'a', []), tar,
            run: (e, a) async {
          File(a[2]).writeAsStringSync('x');
          return ProcessResult(0, 0, '', '');
        }),
        isNull);
    expect(
        await saveImage(
            const LocalImage('podman', 'a', []), '${tmp.path}/z.tar',
            run: (e, a) async => ProcessResult(0, 1, '', 'refus')),
        'refus');
  });
}
