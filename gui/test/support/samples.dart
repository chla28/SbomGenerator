// Petits SBOM des trois formats, pour les tests de panneaux.
import 'dart:convert';

String cyclonedx(List<(String, String, String)> comps) => jsonEncode({
  'bomFormat': 'CycloneDX',
  'specVersion': '1.6',
  'metadata': {
    'component': {'name': 'appli'},
  },
  'components': [
    for (final (name, version, license) in comps)
      {
        'type': name.startsWith('lib') ? 'library' : 'application',
        'name': name,
        'version': version,
        'purl': 'pkg:npm/$name@$version',
        'description': 'Composant $name',
        'supplier': {'name': 'ACME'},
        'hashes': [
          {'alg': 'SHA-256', 'content': 'ab' * 32},
        ],
        if (license.isNotEmpty)
          'licenses': [
            {
              'license': {'id': license},
            },
          ],
      },
  ],
});

String spdx2(List<(String, String, String)> comps) => jsonEncode({
  'spdxVersion': 'SPDX-2.3',
  'name': 'doc-spdx',
  'packages': [
    for (final (name, version, license) in comps)
      {
        'SPDXID': 'SPDXRef-$name',
        'name': name,
        'versionInfo': version,
        'licenseConcluded': license.isEmpty ? 'NOASSERTION' : license,
        'externalRefs': [
          {
            'referenceType': 'purl',
            'referenceLocator': 'pkg:npm/$name@$version',
          },
        ],
      },
  ],
});

/// SPDX 3.0 conforme : licences par relations, annotation séparée.
String spdx3(List<(String, String, String)> comps) => jsonEncode({
  '@context': 'https://spdx.org/rdf/3.0.0/spdx-context.jsonld',
  '@graph': [
    {'type': 'SpdxDocument', 'spdxId': 'doc', 'name': 'doc-spdx3'},
    for (final (name, version, license) in comps) ...[
      {
        'type': 'software_Package',
        'spdxId': 'pkg-$name',
        'name': name,
        'software_packageVersion': version,
        'software_downloadLocation': 'https://example.org/$name',
        'externalIdentifier': [
          {
            'externalIdentifierType': 'packageUrl',
            'identifier': 'pkg:npm/$name@$version',
          },
        ],
      },
      if (license.isNotEmpty) ...[
        {
          'type': 'simplelicensing_LicenseExpression',
          'spdxId': 'lic-$name',
          'simplelicensing_licenseExpression': license,
        },
        {
          'type': 'Relationship',
          'spdxId': 'rel-$name',
          'relationshipType': 'hasConcludedLicense',
          'from': 'pkg-$name',
          'to': ['lic-$name'],
        },
        {
          'type': 'Annotation',
          'spdxId': 'ann-$name',
          'subject': 'pkg-$name',
          'statement': 'sbom_generator:layer:index=1',
        },
      ],
    ],
  ],
});
