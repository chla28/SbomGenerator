import 'dart:io';

import 'package:sbom_generator/host_inventory.dart';
import 'package:sbom_generator/oci_parser.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('host_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  group('lecture des sorties d\'outils', () {
    test('os-release : guillemets, commentaires, CPE', () {
      final os = parseOsRelease('''
# commentaire
NAME="Fedora Linux"
ID=fedora
VERSION_ID=44
PRETTY_NAME="Fedora Linux 44 (Workstation Edition)"
CPE_NAME="cpe:/o:fedoraproject:fedora:44"
''')!;
      expect(os.id, 'fedora');
      expect(os.version, '44');
      expect(os.prettyName, 'Fedora Linux 44 (Workstation Edition)');
      expect(os.cpe, 'cpe:/o:fedoraproject:fedora:44');
      expect(parseOsRelease('NAME=sans id'), isNull);
    });

    test('gemspec : version, plateforme exclue, licences', () {
      final p = parseGemspec('nokogiri-1.15.4-x86_64-linux.gemspec', '''
Gem::Specification.new do |s|
  s.name = "nokogiri".freeze
  s.homepage = "https://nokogiri.org".freeze
  s.licenses = ["MIT".freeze, "Apache-2.0".freeze]
  s.summary = "HTML parser".freeze
end''')!;
      expect(p.name, 'nokogiri');
      expect(p.version, '1.15.4');
      expect(p.license, 'MIT OR Apache-2.0');
      expect(p.url, 'https://nokogiri.org');
      expect(p.purl, 'pkg:gem/nokogiri@1.15.4');
      expect(parseGemspec('pas-un-gemspec.txt', ''), isNull);
    });

    test('cargo : seules les sources registry', () {
      final pkgs = parseCargoCrates2('''
{"installs": {
  "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)": {},
  "monoutil 0.1.0 (path+file:///home/x/monoutil)": {},
  "autre 1.0.0 (git+https://example.org/autre)": {}
}}''');
      expect(pkgs.map((p) => p.purl), ['pkg:cargo/ripgrep@14.1.0']);
      expect(parseCargoCrates2('pas du json'), isEmpty);
      expect(parseCargoCrates2('{}'), isEmpty);
    });

    test('go version -m : dépendances dédoublonnées, devel ignoré', () {
      final pkgs = parseGoVersionM('''
/home/x/go/bin/outil: go1.22.1
\tpath\texample.org/outil
\tmod\texample.org/outil\t(devel)
\tdep\tgithub.com/spf13/cobra\tv1.8.0\th1:abc
\tdep\tgithub.com/spf13/cobra\tv1.8.0\th1:abc
\tdep\texample.org/local\t(devel)
\tdep\tgolang.org/x/sys\tv0.15.0
''');
      expect(pkgs.map((p) => p.purl), [
        'pkg:golang/github.com/spf13/cobra@v1.8.0',
        'pkg:golang/golang.org/x/sys@v0.15.0',
      ]);
    });

    test('flatpak et snap', () {
      final fp =
          parseFlatpakList('Application ID\tVersion\tBranch\tArch\tOrigin\n'
              'org.gimp.GIMP\t2.10.38\tstable\tx86_64\tflathub\n'
              'org.freedesktop.Platform\t\t23.08\tx86_64\tflathub\n');
      expect(fp.map((p) => '${p.name}@${p.version}'),
          ['org.gimp.GIMP@2.10.38', 'org.freedesktop.Platform@23.08']);
      expect(fp.first.arch, 'x86_64');
      expect(fp.first.vendor, 'flathub');

      final sn = parseSnapList('Name Version Rev Tracking Publisher Notes\n'
          'core22 20240111 1122 latest/stable canonical** base\n'
          'hello 2.10 29 - - -\n');
      expect(sn.map((p) => '${p.name}@${p.version}'),
          ['core22@20240111', 'hello@2.10']);
      expect(sn.first.vendor, 'canonical**');
      expect(sn.last.vendor, '');
    });
  });

  group('findHostManifests', () {
    test('ignore node_modules, .git et les dossiers illisibles', () async {
      void touch(String rel) => File('${tmp.path}/$rel')
        ..createSync(recursive: true)
        ..writeAsStringSync('x');
      touch('app/package-lock.json');
      touch('app/sub/Cargo.lock');
      touch('app/node_modules/dep/package-lock.json');
      touch('app/.git/go.sum');
      touch('app/readme.txt');
      final locked = Directory('${tmp.path}/prive')..createSync();
      File('${locked.path}/go.sum').writeAsStringSync('x');
      Process.runSync('chmod', ['000', locked.path]);
      addTearDown(() => Process.runSync('chmod', ['755', locked.path]));

      final warnings = <String>[];
      final found = await findHostManifests(
        [tmp.path],
        (p) => p.endsWith('package-lock.json') || p.endsWith('Cargo.lock'),
        warnings,
      );
      expect(found.map((p) => p.substring(tmp.path.length)), [
        '/app/package-lock.json',
        '/app/sub/Cargo.lock',
      ]);
      // Root lit tout : l'avertissement n'existe que pour un utilisateur normal.
      if (Process.runSync('id', ['-u']).stdout.toString().trim() != '0') {
        expect(warnings, hasLength(1));
      }
    });

    test('dossier racine absent : avertissement, pas d\'exception', () async {
      final warnings = <String>[];
      expect(
          await findHostManifests(
              ['${tmp.path}/absent'], (_) => true, warnings),
          isEmpty);
      expect(warnings, hasLength(1));
    });
  });

  test('racines par défaut : le dossier personnel seulement pour root', () {
    expect(defaultHostScanDirs(home: '/root'), isNot(contains('/root')));
    expect(defaultHostScanDirs(home: '/root', isRoot: true), contains('/root'));
    expect(defaultHostScanDirs(), containsAll(['/usr', '/opt']));
  });

  group('HostInventory.collect', () {
    // Faux rootfs : OS, base dpkg et gems ; les outils sont simulés.
    late String root;
    setUp(() {
      root = '${tmp.path}/rootfs';
      File('$root/etc/os-release')
        ..createSync(recursive: true)
        ..writeAsStringSync(
            'ID=debian\nVERSION_ID=12\nPRETTY_NAME="Debian 12"\n');
      File('$root/var/lib/dpkg/status')
        ..createSync(recursive: true)
        ..writeAsStringSync('''
Package: bash
Status: install ok installed
Maintainer: Debian
Architecture: amd64
Version: 5.2.15-2
Description: shell

Package: purge-moi
Status: deinstall ok config-files
Version: 1
Description: retiré
''');
    });

    HostInventory inventory(
      Map<String, String> tools, {
      Set<String> skip = const {},
      List<String> scanDirs = const [],
    }) =>
        HostInventory(
          skip: skip,
          scanDirs: scanDirs,
          rootDir: root,
          hostname: 'poste1',
          home: '${tmp.path}/home',
          isManifest: (p) => p.endsWith('package-lock.json'),
          run: (exe, args) async {
            final key = '$exe ${args.join(' ')}';
            final out = tools.entries
                .where((e) => key.startsWith(e.key))
                .map((e) => e.value)
                .firstOrNull;
            return out == null
                ? ProcessResult(0, 127, '', 'absent')
                : ProcessResult(0, 0, out, '');
          },
        );

    test('OS, nom d\'hôte, paquets dpkg et outils présents', () async {
      final scan = await inventory({
        'flatpak list': 'org.gimp.GIMP\t2.10.38\tstable\tx86_64\tflathub\n',
        'snap list': 'Name Version Rev\nhello 2.10 29\n',
      }, skip: {
        'python',
        'npm',
        'maven',
        'gem',
        'go',
        'cargo',
        'disk'
      }).collect();
      expect(scan.hostname, 'poste1');
      expect(scan.os!.id, 'debian');
      final purls = scan.packages.map((p) => p.purl).toList();
      expect(purls, contains(startsWith('pkg:deb/bash@5.2.15-2')));
      expect(purls.where((p) => p.contains('purge-moi')), isEmpty);
      expect(scan.packages.map((p) => p.name),
          containsAll(['org.gimp.GIMP', 'hello']));
      expect(scan.warnings, isEmpty);
    });

    test('binaires hors gestionnaire : ELF haché, script ignoré, modules Go',
        () async {
      final bin = Directory('${tmp.path}/home/.local/bin')
        ..createSync(recursive: true);
      File('${bin.path}/outil').writeAsBytesSync([0x7f, 0x45, 0x4c, 0x46, 1, 2]);
      File('${bin.path}/script').writeAsStringSync('#!/bin/sh\necho\n');
      final scan = await inventory({
        'go version -m':
            'x\tpath\tx\n\tdep\tgithub.com/spf13/cobra\tv1.8.0\th1:abc\n',
      }, skip: {'distro', 'disk'}).collect();
      final names = scan.packages.map((p) => p.name).toList();
      expect(names, contains('outil'));
      expect(names, isNot(contains('script')));
      expect(names, contains('github.com/spf13/cobra'));
      final outil = scan.packages.firstWhere((p) => p.name == 'outil');
      expect(outil.purl, startsWith('pkg:generic/outil'));
      expect(outil.hashes.map((h) => h.alg), contains('SHA-256'));
    });

    test('--skip : une source ignorée n\'est pas interrogée', () async {
      final called = <String>[];
      final inv = HostInventory(
        skip: hostSources.toSet(),
        scanDirs: const [],
        rootDir: root,
        isManifest: (_) => false,
        run: (exe, args) async {
          called.add(exe);
          return ProcessResult(0, 127, '', '');
        },
      );
      final scan = await inv.collect();
      expect(called, isEmpty);
      expect(scan.packages, isEmpty);
      expect(scan.os, isNotNull);
    });

    test('outils absents : aucune erreur, listes vides', () async {
      final scan =
          await inventory({}, skip: {'distro', 'binaries', 'disk'}, scanDirs: [tmp.path])
              .collect();
      expect(scan.packages, isEmpty);
      expect(scan.warnings, isEmpty);
    });

    test('manifestes du disque listés pour les parseurs habituels', () async {
      File('${tmp.path}/projet/package-lock.json')
        ..createSync(recursive: true)
        ..writeAsStringSync('{}');
      final scan = await inventory({},
          skip: {'distro', 'python', 'npm', 'maven'},
          scanDirs: ['${tmp.path}/projet']).collect();
      expect(scan.manifestFiles, ['${tmp.path}/projet/package-lock.json']);
    });

    test('gems lus dans specifications/ ; cargo dans .crates2.json', () async {
      final gems = '${tmp.path}/gems';
      File('$gems/specifications/rake-13.1.0.gemspec')
        ..createSync(recursive: true)
        ..writeAsStringSync('s.licenses = ["MIT".freeze]');
      File('${tmp.path}/home/.cargo/.crates2.json')
        ..createSync(recursive: true)
        ..writeAsStringSync(
            '{"installs":{"fd-find 9.0.0 (registry+https://x)":{}}}');
      final scan = await inventory({'gem env gempath': gems},
          skip: {'distro', 'python', 'npm', 'maven', 'go', 'disk'}).collect();
      expect(scan.packages.map((p) => p.purl),
          containsAll(['pkg:gem/rake@13.1.0', 'pkg:cargo/fd-find@9.0.0']));
    });
  });

  test(
      'métadonnées Python : les lignes de continuation ne sont pas des en-têtes',
      () async {
    File('${tmp.path}/lib/python3/site-packages/demo-1.0.dist-info/METADATA')
      ..createSync(recursive: true)
      ..writeAsStringSync('''
Metadata-Version: 2.1
Name: demo
Version: 1.0
License: texte de licence
        name: faux nom
        version: 9.9
Summary: Un paquet

Corps de la description
Name: autre
''');
    final pkgs = await OciParser()
        .scanHostLanguages('host:test', [tmp.path], maven: false, npm: false);
    expect(pkgs.map((p) => '${p.name}@${p.version}'), ['demo@1.0']);
  });

  test('isRootUser : id -u', () async {
    expect(
        await isRootUser(run: (_, __) async => ProcessResult(0, 0, '0\n', '')),
        isTrue);
    expect(
        await isRootUser(run: (_, __) async => ProcessResult(0, 0, '1000', '')),
        isFalse);
    expect(
        await isRootUser(run: (_, __) async => ProcessResult(0, 127, '', '')),
        isFalse);
  });
}
