import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:sbom_generator_gui/models/spdx3_view.dart';

import 'support/samples.dart';

void main() {
  test('normalise version, PURL, licence et annotation', () {
    final graph =
        (jsonDecode(spdx3([('liba', '1.0', 'MIT'), ('nu', '2', '')]))
                as Map)['@graph']
            as List;
    final pkgs = spdx3Packages(graph);
    expect(pkgs.map((p) => p['name']), ['liba', 'nu']);
    final a = pkgs.first;
    expect(a['software:packageVersion'], '1.0');
    expect(a['software:downloadLocation'], 'https://example.org/liba');
    expect(a['concludedLicense'], 'MIT');
    expect(
      (a['externalIdentifier'] as List).single['externalIdentifierType'],
      'purl',
    );
    expect(
      (a['annotation'] as List).single['statement'],
      contains('layer:index=1'),
    );
    expect(pkgs.last['concludedLicense'], isNull);
  });

  test('ancienne forme (≤ 1.10) et types reconnus', () {
    expect(isSpdx3PackageType('software:Package'), isTrue);
    expect(isSpdx3PackageType(['x', 'software_Package']), isTrue);
    expect(isSpdx3PackageType('Relationship'), isFalse);
    expect(spdx3Prop({'software:packageVersion': '3'}, 'packageVersion'), '3');
    final pkgs = spdx3Packages([
      {
        'type': 'software:Package',
        'name': 'old',
        'software:packageVersion': '0.1',
        'concludedLicense': 'ISC',
      },
    ]);
    expect(pkgs.single['software:packageVersion'], '0.1');
    expect(pkgs.single['concludedLicense'], 'ISC');
  });
}
