// Filtre de dates des CVE, arguments du rapport et préférences persistées.
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sbom_generator_gui/models/cve_date_filter.dart';
import 'package:sbom_generator_gui/models/sbom_config.dart';
import 'package:sbom_generator_gui/services/report_export.dart';
import 'package:sbom_generator_gui/services/settings_service.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  group('CveDateFilter', () {
    final jan = DateTime.utc(2024, 1, 1);
    final mar = DateTime.utc(2024, 3, 1);

    test('sans contrainte : tout passe', () {
      expect(CveDateFilter.empty.matches(null, null), isTrue);
      expect(CveDateFilter.empty.hasConstraints, isFalse);
    });

    test('bornes, champ et CVE sans date', () {
      final f = CveDateFilter(after: DateTime.utc(2024, 2));
      expect(f.matches(jan, mar), isFalse);
      expect(f.matches(mar, null), isTrue);
      expect(f.matches(null, null), isFalse);
      expect(f.copyWith(includeUndated: true).matches(null, null), isTrue);
      expect(
        f.copyWith(field: CveDateField.modified).matches(jan, mar),
        isTrue,
      );
      final latest = f.copyWith(field: CveDateField.latest);
      expect(latest.matches(jan, mar), isTrue);
      expect(latest.matches(mar, jan), isTrue);
      expect(latest.matches(jan, null), isFalse);
      expect(latest.matches(null, mar), isTrue);
      expect(f.copyWith(before: jan, after: null).matches(mar, null), isFalse);
    });
  });

  test('reportArgs : options facultatives', () {
    expect(reportArgs(input: 'i', output: 'o', severity: 'high'), [
      'report',
      '--input',
      'i',
      '--output',
      'o',
      '--format',
      'pdf',
      '--severity',
      'high',
    ]);
    expect(
      reportArgs(
        input: 'i',
        output: 'o',
        severity: 'all',
        compareWith: 'b',
        applyVex: false,
      ),
      containsAllInOrder(['--compare-with', 'b', '--no-vex']),
    );
  });

  group('SettingsService', () {
    setUp(() => SharedPreferences.setMockInitialValues({}));

    test('valeurs par défaut puis relecture', () async {
      expect(await SettingsService.loadConfig(), isNull);
      expect(await SettingsService.loadTheme(), ThemeMode.system);
      expect(await SettingsService.loadThemeColorIndex(), 0);
      expect(await SettingsService.loadScanEnrichOnline(), isTrue);
      expect(await SettingsService.loadVex(), isNull);
      expect(await SettingsService.loadLanguage(), isNull);
      expect(await SettingsService.loadReportSeverity(), isNull);

      for (final mode in ThemeMode.values) {
        await SettingsService.saveTheme(mode);
        expect(await SettingsService.loadTheme(), mode);
      }
      await SettingsService.saveThemeColorIndex(3);
      await SettingsService.saveScanEnrichOnline(false);
      await SettingsService.saveVex('{}');
      await SettingsService.saveLanguage('en');
      await SettingsService.saveReportSeverity('high');
      expect(await SettingsService.loadThemeColorIndex(), 3);
      expect(await SettingsService.loadScanEnrichOnline(), isFalse);
      expect(await SettingsService.loadVex(), '{}');
      expect(await SettingsService.loadLanguage(), 'en');
      expect(await SettingsService.loadReportSeverity(), 'high');
    });

    test('profils : ajout, relecture, suppression, contenu corrompu', () async {
      final config = SbomConfig();
      await SettingsService.saveConfig(config);
      expect(await SettingsService.loadConfig(), isNotNull);
      await SettingsService.saveProfile('mon profil', config);
      await SettingsService.saveProfile('mon profil', config);
      expect(await SettingsService.listProfiles(), ['mon profil']);
      expect(await SettingsService.loadProfile('mon profil'), isNotNull);
      expect(await SettingsService.loadProfile('absent'), isNull);
      await SettingsService.deleteProfile('mon profil');
      expect(await SettingsService.listProfiles(), isEmpty);

      SharedPreferences.setMockInitialValues({'sbom_config_v1': '{'});
      expect(await SettingsService.loadConfig(), isNull);
    });

    test('langue transmise au CLI seulement si imposée', () {
      SettingsService.cliLang = null;
      expect(SettingsService.cliEnvironment, isEmpty);
      SettingsService.cliLang = 'en';
      expect(SettingsService.cliEnvironment, {'SBOM_LANG': 'en'});
      SettingsService.cliLang = null;
      expect(SettingsService.cliBinary, endsWith('sbom-generator'));
    });
  });
}
