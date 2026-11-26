import 'dart:io';

import 'package:sbom_generator/asciidoc_generator.dart';
import 'package:sbom_generator/html_generator.dart';
import 'package:sbom_generator/image_layers.dart';
import 'package:sbom_generator/models.dart';
import 'package:test/test.dart';

WheelPackage _pkg(String name,
        {String license = 'MIT', String url = '', String type = 'npm'}) =>
    WheelPackage(
      name: name,
      version: '1.0',
      license: license,
      url: url,
      summary: 'résumé <b>',
      vendor: '',
      arch: 'any',
      sourceRef: 'x',
      requires: const [],
      provides: [name],
      packageType: type,
    );

final _digest1 = 'sha256:${'1' * 64}';
final _digest2 = 'sha256:${'2' * 64}';

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('gen_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  final layers = layersFromConfig([
    _digest1,
    _digest2
  ], [
    {'created_by': 'ADD base'},
    {'created_by': 'RUN echo {attr} +++x+++'},
  ]);
  final summary = LayerSummary(
    layer: layers[1],
    total: 1,
    added: 1,
    modified: 0,
    removed: 1,
    fileBase: 'app.layer-02-222222222222',
    documentUuid: 'aaaaaaaa-0000-4000-8000-000000000002',
  );
  final layerDoc = LayerAnnotations.forLayer(
    mode: 'rootfs',
    self: summary,
    delta: LayerDelta(
      added: [_pkg('curl')],
      modified: const [],
      removed: [_pkg('busybox')],
    ),
    documentUuid: summary.documentUuid,
    globalUuid: 'bbbbbbbb-0000-4000-8000-000000000000',
    globalFileBase: 'app',
  );
  final globalDoc = LayerAnnotations.forGlobal(
    mode: 'rootfs',
    layers: [summary],
    originByRef: const {},
    documentUuid: 'bbbbbbbb-0000-4000-8000-000000000000',
  );

  group('HtmlGenerator', () {
    Future<String> html(List<Package> packages,
        {String? name, LayerAnnotations? layers}) async {
      final out = '${tmp.path}/r.html';
      await HtmlGenerator()
          .writeToFile(packages, out, documentName: name, layers: layers);
      return File(out).readAsStringSync();
    }

    test('échappe les valeurs et compte les licences absentes', () async {
      final doc = await html([
        _pkg('<script>x</script>', url: 'https://e.org/?a=1&b="2"'),
        _pkg('nu', license: '', type: 'pypi'),
      ], name: 'Démo & co');
      expect(doc, startsWith('<!DOCTYPE html>'));
      expect(doc, contains('<title>Démo &amp; co</title>'));
      expect(doc, contains('&lt;script&gt;x&lt;/script&gt;'));
      expect(doc, isNot(contains('<script>x</script>')));
      expect(doc, contains('https://e.org/?a=1&amp;b=&quot;2&quot;'));
      expect(doc, contains('<option value="pypi">pypi (1)</option>'));
      expect(doc, contains('<em>—</em>'));
    });

    test('liste vide : document valide', () async {
      expect(await html(const []), contains('SBOM Report'));
    });

    test('couche : titre, description et composants supprimés', () async {
      final doc = await html([_pkg('curl')], name: 'app', layers: layerDoc);
      expect(doc, contains('<title>app — '));
      expect(doc, contains('layer-info'));
      expect(doc, contains('busybox 1.0'));
      expect(doc, contains('sortTable(7)'));
    });

    test('SBOM global : colonne de couche sans section supprimés', () async {
      final doc = await html([_pkg('curl')], layers: globalDoc);
      expect(doc, contains(globalDoc.columnTitle));
      expect(doc, isNot(contains('busybox')));
    });
  });

  group('AsciidocGenerator', () {
    Future<String> adoc(List<Package> packages,
        {String? name, LayerAnnotations? layers}) async {
      final out = '${tmp.path}/r.adoc';
      await AsciidocGenerator()
          .writeToFile(packages, out, documentName: name, layers: layers);
      return File(out).readAsStringSync();
    }

    test('tri par nom, échappement de « | », licence inconnue', () async {
      final doc = await adoc([_pkg('zlib'), _pkg('a|b', license: '')]);
      expect(doc, startsWith('= '));
      expect(doc.indexOf(r'a\|b'), lessThan(doc.indexOf('zlib')));
      expect(doc, contains('(inconnue)'));
      expect(doc, contains('2 paquet(s)'));
    });

    test('couche : attributs neutralisés et table des supprimés', () async {
      final doc = await adoc([_pkg('curl')], name: 'app', layers: layerDoc);
      expect(doc, startsWith('= app — '));
      expect(doc, contains('== '));
      expect(doc, contains('| busybox |'));
      expect(doc, isNot(contains(' {attr}')));
    });
  });
}
