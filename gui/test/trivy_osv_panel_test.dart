// Panneaux Trivy et OSV-Scanner : parseurs de résultats, options, aperçu des
// commandes et validations. Aucun scanner n'est lancé.
import 'dart:convert';

import 'package:flutter/services.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/sbom_result.dart';
import 'package:sbom_generator_gui/widgets/osv_panel.dart';
import 'package:sbom_generator_gui/widgets/trivy_panel.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/harness.dart';

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  group('TrivyVuln.fromJson', () {
    test('trie par sévérité et lit les dates', () {
      final vulns = TrivyVuln.fromJson(
        jsonEncode({
          'Results': [
            {
              'Vulnerabilities': [
                {'VulnerabilityID': 'CVE-2', 'Severity': 'LOW'},
                {
                  'VulnerabilityID': 'CVE-1',
                  'Severity': 'CRITICAL',
                  'PkgName': 'liba',
                  'InstalledVersion': '1',
                  'FixedVersion': '2',
                  'PublishedDate': '2024-01-02T00:00:00Z',
                  'LastModifiedDate': 'pas une date',
                },
              ],
            },
            {},
          ],
        }),
      );
      expect(vulns.map((v) => v.id), ['CVE-1', 'CVE-2']);
      expect(vulns.first.publishedDate, DateTime.utc(2024, 1, 2));
      expect(vulns.first.modifiedDate, isNull);
    });

    test('JSON invalide : FormatException', () {
      expect(() => TrivyVuln.fromJson('{'), throwsFormatException);
    });
  });

  group('OsvVuln.fromJson', () {
    test('alias CVE, sévérité CVSS de groupe et version corrigée', () {
      final vulns = OsvVuln.fromJson(
        jsonEncode({
          'results': [
            {
              'packages': [
                {
                  'package': {
                    'name': 'liba',
                    'version': '1.0',
                    'ecosystem': 'npm',
                  },
                  'groups': [
                    {
                      'ids': ['GHSA-1'],
                      'max_severity': '9.8',
                    },
                  ],
                  'vulnerabilities': [
                    {
                      'id': 'GHSA-1',
                      'aliases': ['CVE-2024-1'],
                      'published': '2024-01-01T00:00:00Z',
                      'affected': [
                        {
                          'ranges': [
                            {
                              'events': [
                                {'introduced': '0'},
                                {'fixed': '1.1'},
                              ],
                            },
                          ],
                        },
                      ],
                    },
                    {
                      'id': 'GHSA-2',
                      'database_specific': {'severity': 'MODERATE'},
                    },
                  ],
                },
              ],
            },
          ],
        }),
      );
      final first = vulns.firstWhere((v) => v.id == 'CVE-2024-1');
      expect(first.severity, 'Critical');
      expect(first.fixedVersion, '1.1');
      expect(vulns.map((v) => v.id), contains('GHSA-2'));
    });
  });

  const outputs = [OutputFile(path: '/tmp/zz-absent.cdx.json', size: '1 KB')];

  for (final (name, panel, tool) in [
    ('Trivy', const TrivyPanel(outputFiles: outputs), 'trivy'),
    ('OSV-Scanner', const OsvPanel(outputFiles: outputs), 'osv-scanner'),
  ]) {
    group('panneau $name', () {
      testWidgets('SBOM généré proposé et fichier absent signalé', (
        tester,
      ) async {
        await pumpPanel(tester, panel);
        await settleIo(tester, rounds: 2);
        expect(find.text('/tmp/zz-absent.cdx.json'), findsWidgets);
        await tester.tap(find.textContaining('Analyser avec'));
        await settleIo(tester, rounds: 3);
        expect(find.textContaining('Fichier introuvable'), findsWidgets);
      });

      testWidgets('aperçu de la commande exécutée', (tester) async {
        await pumpPanel(tester, panel);
        await tester.tap(find.text('CLI Commande'));
        await tester.pumpAndSettle();
        expect(find.textContaining('$tool '), findsWidgets);
        expect(find.textContaining('zz-absent.cdx.json'), findsWidgets);
      });

      testWidgets('source image puis paquet : champs et validations', (
        tester,
      ) async {
        await pumpPanel(tester, panel);
        await tester.tap(find.text('Image de conteneur'));
        await tester.pumpAndSettle();
        expect(find.textContaining('nginx:latest'), findsWidgets);
        await tester.tap(find.textContaining('Analyser avec'));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('Veuillez indiquer une image'),
          findsWidgets,
        );
        await tester.enterText(find.byType(TextField).first, 'alpine:3.19');
        await tester.tap(find.text('CLI Commande'));
        await tester.pumpAndSettle();
        expect(find.textContaining('alpine:3.19'), findsWidgets);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();

        await tester.tap(find.text('Paquet / archive'));
        await tester.pumpAndSettle();
        expect(find.text('Profondeur'), findsOneWidget);
        await tester.tap(find.textContaining('Analyser avec'));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('Veuillez sélectionner un paquet'),
          findsWidgets,
        );
      });
    });
  }

  testWidgets('Trivy : options reflétées dans la commande', (tester) async {
    await pumpPanel(tester, const TrivyPanel(outputFiles: outputs));
    await tester.tap(find.widgetWithText(FilterChip, 'CRITICAL'));
    await tester.pumpAndSettle();
    for (final box in find.byType(Checkbox).evaluate().toList()) {
      await tester.tap(find.byWidget(box.widget), warnIfMissed: false);
      await tester.pumpAndSettle();
    }
    await tester.tap(find.text('CLI Commande'));
    await tester.pumpAndSettle();
    expect(find.textContaining('--severity CRITICAL'), findsWidgets);
  });
}
