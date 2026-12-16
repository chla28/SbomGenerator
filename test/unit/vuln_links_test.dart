import 'dart:io';

import 'package:sbom_generator/vuln_links.dart';
import 'package:test/test.dart';

void main() {
  const nvd = 'https://nvd.nist.gov/vuln/detail';

  test('une CVE, préfixée ou non par une distribution, pointe sur NVD', () {
    expect(vulnUrl('CVE-2024-1234'), '$nvd/CVE-2024-1234');
    expect(vulnUrl('DEBIAN-CVE-2024-1234'), '$nvd/CVE-2024-1234');
  });

  test('les autres identifiants pointent vers leur source', () {
    expect(vulnUrl('GHSA-abcd-efgh-ijkl'),
        'https://github.com/advisories/GHSA-abcd-efgh-ijkl');
    expect(vulnUrl('RHSA-2024:1'),
        'https://osv.dev/vulnerability/RHSA-2024%3A1');
    expect(vulnUrl(''), '');
  });

  test('liens AsciiDoc et Markdown', () {
    expect(adocVulnLink('CVE-2024-1234'), '$nvd/CVE-2024-1234[CVE-2024-1234]');
    expect(mdVulnLink('CVE-2024-1234'), '[CVE-2024-1234]($nvd/CVE-2024-1234)');
  });

  test('la copie de la GUI est identique', () {
    expect(File('gui/lib/models/vuln_links.dart').readAsStringSync(),
        File('lib/vuln_links.dart').readAsStringSync());
  });
}
