/// Parseurs d'archives qui s'appuient sur `python3` et `dpkg-deb` : les
/// fixtures sont construites à la volée.
@TestOn('posix')
library;

import 'dart:io';

import 'package:sbom_generator/deb_parser.dart';
import 'package:sbom_generator/tar_parser.dart';
import 'package:sbom_generator/wheel_parser.dart';
import 'package:sbom_generator/zip_parser.dart';
import 'package:test/test.dart';

bool _has(String tool) {
  try {
    return Process.runSync(tool, ['--version']).exitCode == 0;
  } on ProcessException {
    return false;
  }
}

/// Crée un zip (ou tar.gz selon l'extension) à partir de « nom → contenu ».
const _archiveScript = r'''
import sys, json, io, zipfile, tarfile
out, files = sys.argv[1], json.loads(sys.argv[2])
if out.endswith('.tar.gz'):
    with tarfile.open(out, 'w:gz') as t:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name); info.size = len(data)
            t.addfile(info, io.BytesIO(data))
else:
    with zipfile.ZipFile(out, 'w') as z:
        for name, content in files.items():
            z.writestr(name, content)
''';

const _metadata = '''
Metadata-Version: 2.1
Name: Demo_Pkg
Version: 1.2.3
Summary: Un paquet de démonstration
Author-email: "Jane Doe" <jane@example.org>
Classifier: License :: OSI Approved :: MIT License
Classifier: License :: OSI Approved :: Apache Software License
Project-URL: Homepage, https://example.org/demo
Requires-Dist: Requests_Toolbelt (>=1.0) ; python_version > "3"
Description-Content-Type: text/plain
 suite repliée

Corps ignoré
''';

const _mit = 'MIT License\n\nPermission is hereby granted, free of charge, '
    'to any person obtaining a copy of this software and associated '
    'documentation files (the "Software"), to deal in the Software.';

void main() {
  final python = _has('python3');
  final dpkg = _has('dpkg-deb');
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('arch_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  String archive(String name, Map<String, String> files) {
    final path = '${tmp.path}/$name';
    final json =
        '{${files.entries.map((e) => '${_q(e.key)}: ${_q(e.value)}').join(',')}}';
    final r = Process.runSync('python3', ['-c', _archiveScript, path, json]);
    expect(r.exitCode, 0, reason: '${r.stderr}');
    return path;
  }

  group('WheelParser', skip: python ? false : 'python3 absent', () {
    test('métadonnées RFC 822, empreinte et plateforme du nom', () async {
      final path = archive('demo_pkg-1.2.3-py3-none-manylinux_x86_64.whl',
          {'demo_pkg-1.2.3.dist-info/METADATA': _metadata});
      final p = (await WheelParser().parseWheelFile(path))!;
      expect(p.name, 'Demo_Pkg');
      expect(p.version, '1.2.3');
      expect(p.purl, 'pkg:pypi/demo-pkg@1.2.3');
      expect(p.license, 'MIT License OR Apache Software License');
      expect(p.url, 'https://example.org/demo');
      expect(p.vendor, 'Jane Doe');
      expect(p.arch, 'manylinux_x86_64');
      expect(p.requires, ['requests-toolbelt']);
      expect(p.hashes, isNotEmpty);
    });

    test('sans METADATA ou sans Name : null', () async {
      final empty = archive('a-1-py3-none-any.whl', {'x.txt': 'x'});
      expect(await WheelParser().parseWheelFile(empty), isNull);
      final noName = archive(
          'b-1-py3-none-any.whl', {'b.dist-info/METADATA': 'Version: 1\n'});
      expect(await WheelParser().parseWheelFile(noName), isNull);
    });

    test('parseMetadataText : texte vide, UNKNOWN ignoré', () {
      expect(WheelParser().parseMetadataText('x', ''), isNull);
      final p = WheelParser().parseMetadataText(
          'x', 'Name: a\nLicense: UNKNOWN\nHome-page: UNKNOWN\n')!;
      expect(p.license, '');
      expect(p.url, '');
      expect(p.arch, 'any');
    });
  });

  group('ZipParser / TarParser', skip: python ? false : 'python3 absent', () {
    for (final ext in ['zip', 'tar.gz']) {
      Future<dynamic> parse(String path) => ext == 'zip'
          ? ZipParser().parseZipFile(path)
          : TarParser().parseTarFile(path);

      test('$ext : sdist Python reconnu par PKG-INFO', () async {
        final path =
            archive('demo-1.2.3.$ext', {'demo-1.2.3/PKG-INFO': _metadata});
        final p = await parse(path);
        expect(p.purl, 'pkg:pypi/demo-pkg@1.2.3');
      });

      test('$ext : archive générique, nom du fichier et licence', () async {
        final path = archive('apache-tomcat-10.1.44.$ext',
            {'apache-tomcat-10.1.44/LICENSE': _mit});
        final p = await parse(path);
        expect(p.purl, 'pkg:generic/apache-tomcat@10.1.44');
        expect(p.license, 'MIT');
      });

      test('$ext : fichier corrompu → null', () async {
        final path = '${tmp.path}/bad-1.0.$ext';
        File(path).writeAsStringSync('pas une archive');
        expect(await parse(path), isNull);
      });
    }
  });

  group('DebParser', skip: dpkg ? false : 'dpkg-deb absent', () {
    String deb(String control) {
      final root = Directory('${tmp.path}/pkg/DEBIAN')
        ..createSync(recursive: true);
      File('${root.path}/control').writeAsStringSync(control);
      Process.runSync('chmod', ['-R', '755', '${tmp.path}/pkg']);
      final out = '${tmp.path}/demo.deb';
      final r =
          Process.runSync('dpkg-deb', ['--build', '${tmp.path}/pkg', out]);
      expect(r.exitCode, 0, reason: '${r.stderr}');
      return out;
    }

    test('champs de contrôle, dépendances et empreinte', () async {
      final path = deb('''
Package: demo
Version: 2.0-1
Architecture: amd64
Maintainer: Jane Doe <jane@example.org>
Homepage: https://example.org
Depends: libc6 (>= 2.34), zlib1g | zlib2g
Description: Résumé court
 description longue
''');
      final p = (await DebParser().parseDebFile(path))!;
      expect(p.purl, 'pkg:deb/demo@2.0-1?arch=amd64');
      expect(p.summary, 'Résumé court');
      expect(p.requires, ['libc6', 'zlib1g', 'zlib2g']);
      expect(p.url, 'https://example.org');
      expect(p.hashes, isNotEmpty);
    });

    test('fichier qui n\'est pas un .deb : null', () async {
      final path = '${tmp.path}/x.deb';
      File(path).writeAsStringSync('non');
      expect(await DebParser().parseDebFile(path), isNull);
    });
  });
}

/// Chaîne JSON (les contenus de test n'ont pas de caractère de contrôle rare).
String _q(String s) =>
    '"${s.replaceAll(r'\', r'\\').replaceAll('"', r'\"').replaceAll('\n', r'\n')}"';
