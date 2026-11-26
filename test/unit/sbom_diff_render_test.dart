import 'dart:async';

import 'package:sbom_generator/sbom_diff.dart';
import 'package:test/test.dart';

Map<String, dynamic> _sbom(
        List<(String, String, String)> comps, List<(String, int)> layers) =>
    {
      'bomFormat': 'CycloneDX',
      'metadata': {
        'component': {
          'properties': [
            for (var i = 0; i < layers.length; i++)
              {
                'name': 'sbom_generator:layers:${'$i'.padLeft(3, '0')}',
                'value':
                    '{"digest":"sha256:${layers[i].$1 * 20}","added":${layers[i].$2}}',
              },
          ],
        },
      },
      'components': [
        for (final (name, version, license) in comps)
          {
            'name': name,
            'version': version,
            'purl': 'pkg:npm/$name@$version',
            if (license.isNotEmpty)
              'licenses': [
                {
                  'license': {'id': license}
                }
              ],
          },
      ],
    };

List<String> _printed(void Function() body) {
  final lines = <String>[];
  runZoned(body,
      zoneSpecification: ZoneSpecification(
          print: (self, parent, zone, line) => lines.add(line)));
  return lines;
}

void main() {
  final differ = SbomDiffer();
  final before = _sbom([
    ('gone', '1', ''),
    ('up', '1', 'MIT'),
    ('same', '1', 'MIT'),
  ], [
    ('a', 1),
    ('b', 2),
  ]);
  final after = _sbom([
    ('new', '1', ''),
    ('up', '2', 'ISC'),
    ('same', '1', ''),
  ], [
    ('b', 3),
    ('c', 1),
  ]);
  final result = differ.diff(before, after);

  test('printDiff : toutes les sections, sans codes ANSI', () {
    final out =
        _printed(() => differ.printDiff(result, color: false)).join('\n');
    expect(out, isNot(contains('\x1B[')));
    expect(out, contains('+ new 1  pkg:npm/new@1'));
    expect(out, contains('- gone 1'));
    expect(out, contains('~ up  1 → 2'));
    expect(out, contains('MIT → ISC'));
    expect(out, contains('~ same 1'));
    expect(out, contains('MIT → —'));
    expect(out, contains('sha256:aaaaaaaaaaaa'));
    expect(out, contains('+2 ~0 -0 → +3 ~0 -0'));
  });

  test('printDiff : couleurs et diff vide', () {
    expect(_printed(() => differ.printDiff(result)).join(), contains('\x1B['));
    final none = differ.diff(before, before);
    expect(none.isEmpty, isTrue);
    expect(_printed(() => differ.printDiff(none, color: false)), hasLength(1));
  });

  test('toJson : compteurs, modifications et couches', () {
    final json = differ.toJson(result);
    expect(json['summary'], {
      'added': 1,
      'removed': 1,
      'updated': 1,
      'modified': 1,
      'total_changes': 4,
    });
    expect((json['updated'] as List).single['changes']['license'],
        {'before': 'MIT', 'after': 'ISC'});
    expect((json['modified'] as List).single['name'], 'same');
    final layers = json['layers'] as Map;
    expect(layers['added'], ['sha256:cccccccccccc']);
    expect(layers['removed'], ['sha256:aaaaaaaaaaaa']);
    expect((layers['changed'] as Map).keys, ['sha256:bbbbbbbbbbbb']);
  });
}
