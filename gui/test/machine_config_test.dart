import 'package:flutter_test/flutter_test.dart';
import 'package:sbom_generator_gui/models/machine_config.dart';

void main() {
  test('arguments par défaut : partiel sans root, toutes sources', () {
    final c = MachineConfig(outputDir: '/sortie', name: 'poste');
    expect(c.toArgs(), [
      'system', '--allow-non-root', '--format', 'cyclonedx', '--name', 'poste',
      '--output', '/sortie/poste', //
    ]);
  });

  test('sources décochées, dossiers, conteneurs, formats', () {
    final c = MachineConfig(
      outputDir: '/o',
      name: 'm',
      sources: {'distro', 'disk'},
      scanDirs: ['/home/projets', '/data'],
      containers: true,
      formats: {'cyclonedx', 'spdx3'},
    );
    final a = c.toArgs();
    expect(a[a.indexOf('--skip') + 1],
        'python,npm,maven,gem,go,cargo,flatpak,snap,binaries');
    expect(a, containsAllInOrder(['--scan-dir', '/home/projets']));
    expect(a, containsAllInOrder(['--scan-dir', '/data']));
    expect(a, contains('--containers'));
    expect(a[a.indexOf('--format') + 1], 'cyclonedx,spdx3');
  });

  test('nom vide : nom d\'hôte sans option --name ; espaces neutralisés', () {
    final a = MachineConfig(outputDir: '/o').toArgs();
    expect(a, isNot(contains('--name')));
    expect(MachineConfig(outputDir: '/o', name: 'Serveur A').outputBase,
        '/o/Serveur_A');
  });

  test('validité : source, format et dossier requis', () {
    expect(MachineConfig(outputDir: '/o').isValid, isTrue);
    expect(MachineConfig(outputDir: '/o', sources: {}).isValid, isFalse);
    expect(MachineConfig(outputDir: '/o', formats: {}).isValid, isFalse);
    expect(MachineConfig(outputDir: '').isValid, isFalse);
  });

  test('sans élévation : la CLI est lancée directement', () {
    final l = MachineConfig(outputDir: '/o').launch('/usr/bin/cli');
    expect(l.executable, isNull);
    expect(l.args.first, 'system');
  });

  test('avec élévation : pkexec, chemin absolu, langue, pas de --allow-non-root',
      () {
    final l = MachineConfig(outputDir: '/o', elevate: true).launch(
      'sbom-generator',
      lang: 'fr',
      resolve: (c) => '/opt/app/$c',
    );
    expect(l.executable, 'pkexec');
    expect(l.args.take(4),
        ['/usr/bin/env', 'SBOM_LANG=fr', '/opt/app/sbom-generator', 'system']);
    expect(l.args, isNot(contains('--allow-non-root')));
  });

  test('ligne de commande affichée', () {
    final line = MachineConfig(outputDir: '/o', name: 'x', elevate: true)
        .toCommandLine('/usr/bin/cli');
    expect(line, startsWith('pkexec /usr/bin/env /usr/bin/cli system'));
  });

  test('resolveInPath : absolu inchangé, introuvable = null', () {
    expect(resolveInPath('/bin/sh'), '/bin/sh');
    expect(resolveInPath('commande-inexistante-xyz'), isNull);
  });
}
