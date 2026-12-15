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
    // Faux flux d'export : écrit une archive d'un petit système de fichiers ;
    // `tar` est le vrai.
    Future<({int exitCode, String error})> exportStream(
        List<String> cmd, String path) async {
      final src = Directory('${tmp.path}/src')..createSync(recursive: true);
      File('${src.path}/etc/os-release')
        ..createSync(recursive: true)
        ..writeAsStringSync('ID=alpine\n');
      Directory('${src.path}/dev').createSync();
      File('${src.path}/dev/fichier').writeAsStringSync('x');
      final r = await Process.run('tar', ['-cf', path, '-C', src.path, '.']);
      return (exitCode: r.exitCode, error: '');
    }

    test('extrait le contenu sauf /dev', () async {
      final dest = Directory('${tmp.path}/work')..createSync();
      final err = await exportContainerRootfs(
          const RunningContainer('podman', 'c1', 'web', 'img'), dest,
          stream: exportStream);
      expect(err, isNull);
      expect(File('${dest.path}/rootfs/etc/os-release').existsSync(), isTrue);
      expect(File('${dest.path}/rootfs/dev/fichier').existsSync(), isFalse);
      expect(File('${dest.path}/rootfs.tar').existsSync(), isFalse);
    });

    test('export en échec : message d\'erreur', () async {
      final dest = Directory('${tmp.path}/work2')..createSync();
      final err = await exportContainerRootfs(
          const RunningContainer('podman', 'c1', 'web', 'img'), dest,
          stream: (cmd, path) async {
        File(path).writeAsStringSync('');
        return (exitCode: 125, error: 'no such container');
      });
      expect(err, 'no such container');
    });

    test('la commande d\'export passe par le compte du conteneur', () async {
      final dest = Directory('${tmp.path}/work3')..createSync();
      late List<String> seen;
      await exportContainerRootfs(
          const RunningContainer('podman', 'c1', 'web', 'img',
              access: EngineAccess.account('alice', 1001, '/home/alice')),
          dest, stream: (cmd, path) async {
        seen = cmd;
        File(path).writeAsStringSync('');
        return (exitCode: 1, error: 'x');
      });
      expect(seen.take(4), ['runuser', '-u', 'alice', '--']);
      expect(seen.skip(seen.length - 2), ['export', 'c1']);
    });
  });

  test('saveImage : succès si l\'archive est écrite', () async {
    final tar = '${tmp.path}/i.tar';
    expect(
        await saveImage(const LocalImage('podman', 'a', []), tar,
            stream: (cmd, path) async {
          expect(cmd, ['podman', 'save', 'a']);
          File(path).writeAsStringSync('x');
          return (exitCode: 0, error: '');
        }),
        isNull);
    expect(
        await saveImage(
            const LocalImage('podman', 'a', []), '${tmp.path}/z.tar',
            stream: (cmd, path) async {
          File(path).writeAsStringSync('');
          return (exitCode: 1, error: 'refus');
        }),
        'refus');
  });

  group('comptes', () {
    const passwd = '''
root:x:0:0:root:/root:/bin/bash
alice:x:1001:1001::/home/alice:/bin/bash
svc:x:998:998::/var/lib/svc:/sbin/nologin
bob:x:1002:1002::/home/bob:/bin/bash
nobody:x:65534:65534::/nonexistent:/sbin/nologin
# commentaire
ligne cassée
''';

    test('parsePasswd : champs et lignes ignorées', () {
      final e = parsePasswd(passwd);
      expect(e.map((x) => x.name), ['root', 'alice', 'svc', 'bob', 'nobody']);
      expect(e[1].uid, 1001);
      expect(e[1].home, '/home/alice');
    });

    test('comptes avec stockage : service inclus, root et nobody exclus', () {
      final has = {
        '/home/alice/.local/share/containers/storage',
        '/var/lib/svc/.local/share/docker',
        '/root/.local/share/containers/storage',
      };
      final accounts = discoverContainerAccounts(passwd, exists: has.contains);
      expect(accounts.map((a) => a.user), ['alice', 'svc']);
      expect(accounts.first.runtimeDir, '/run/user/1001');
    });

    test('commande d\'un compte : runuser, HOME et XDG_RUNTIME_DIR', () {
      const a = EngineAccess.account('alice', 1001, '/home/alice');
      expect(a.command('podman', ['ps']), [
        'runuser', '-u', 'alice', '--', 'env', 'HOME=/home/alice',
        'XDG_RUNTIME_DIR=/run/user/1001', 'podman', 'ps', //
      ]);
      expect(const EngineAccess.self().command('podman', ['ps']),
          ['podman', 'ps']);
    });

    // Faux moteurs : chaque compte a sa propre image et son conteneur.
    Future<ProcessResult> engines(String exe, List<String> args) async {
      if (exe == 'runuser' && args.first == '--version') {
        return ProcessResult(0, 0, 'runuser', '');
      }
      final who = exe == 'runuser' ? args[1] : 'self';
      final cmd = exe == 'runuser'
          ? args.skip(args.indexWhere((a) => a == 'podman' || a == 'docker'))
          : [exe, ...args];
      final c = cmd.toList();
      if (c.first == 'docker') return ProcessResult(0, 127, '', '');
      if (c[1] == '--version') return ProcessResult(0, 0, 'podman', '');
      if (c[1] == 'images') {
        return ProcessResult(0, 0, 'img-$who\tr/$who\t1\n', '');
      }
      return ProcessResult(0, 0, 'c-$who\tweb-$who\tr/$who:1\n', '');
    }

    test('root : le compte courant puis chaque compte, sous leur identité',
        () async {
      File('${tmp.path}/passwd').writeAsStringSync(passwd);
      final scans = await listAllContainers(
        allAccounts: true,
        passwdPath: '${tmp.path}/passwd',
        run: engines,
        exists: (p) =>
            p.startsWith('/home/alice/.local') ||
            p.startsWith('/var/lib/svc/.local/share/docker') ||
            p == '/run/user/1001',
      );
      expect(scans.map((s) => s.access.label), ['', 'alice', 'svc']);
      expect(scans[0].images.single.id, 'img-self');
      expect(scans[1].images.single.id, 'img-alice');
      expect(scans[1].running.single.name, 'web-alice');
      // Compte de service sans /run/user/UID : images lues, conteneurs en
      // cours signalés comme invisibles.
      expect(scans[2].images.single.id, 'img-svc');
      expect(scans[2].running, isEmpty);
      expect(scans[2].warnings.single, contains('/run/user/998 absent'));
    });

    test('sans root : le compte courant seulement', () async {
      File('${tmp.path}/passwd').writeAsStringSync(passwd);
      final scans = await listAllContainers(
          passwdPath: '${tmp.path}/passwd', run: engines);
      expect(scans, hasLength(1));
      expect(scans.single.access.isSelf, isTrue);
    });

    test('runuser absent : avertissement, compte courant conservé', () async {
      File('${tmp.path}/passwd').writeAsStringSync(passwd);
      final scans = await listAllContainers(
        allAccounts: true,
        passwdPath: '${tmp.path}/passwd',
        exists: (p) => p.contains('/home/alice/.local'),
        run: (exe, args) async => exe == 'runuser'
            ? ProcessResult(0, 127, '', '')
            : await engines(exe, args),
      );
      expect(scans, hasLength(1));
      expect(scans.single.warnings.last, contains('runuser introuvable'));
      expect(scans.single.warnings.last, contains('alice'));
    });
  });
}
