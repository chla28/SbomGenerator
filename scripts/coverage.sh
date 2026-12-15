#!/usr/bin/env bash
# coverage.sh — Mesure la couverture de lignes des tests et applique un seuil.
#
# La mesure porte sur lib/ (CLI) et gui/lib/ (GUI), en processus. Les
# sous-processus lancés par les tests d'intégration (`dart run bin/…`) ne sont
# pas comptés : bin/sbom_generator.dart n'apparaît donc pas dans le total.
#
# Usage : ./scripts/coverage.sh [--cli-only|--gui-only] [--min-cli N]
#                               [--min-gui N] [--no-check]
#   --min-cli N   seuil CLI en % (défaut : 85)
#   --min-gui N   seuil GUI en % (défaut : 65)
#   --no-check    affiche les taux sans faire échouer
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

MIN_CLI=85
MIN_GUI=65
RUN_CLI=true
RUN_GUI=true
CHECK=true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cli-only) RUN_GUI=false ;;
    --gui-only) RUN_CLI=false ;;
    --min-cli)  MIN_CLI="${2:?--min-cli attend un nombre}"; shift ;;
    --min-gui)  MIN_GUI="${2:?--min-gui attend un nombre}"; shift ;;
    --no-check) CHECK=false ;;
    --help|-h)  sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
                exit 0 ;;
    *) echo "Option inconnue : $1" >&2; exit 1 ;;
  esac
  shift
done

# Un fichier qu'aucun test ne charge est absent du rapport et gonflerait le
# taux : un test temporaire importe tout lib/ pour le compter à 0 %.
probe=""
cleanup() { [[ -n "$probe" ]] && rm -f "$probe"; return 0; }
trap cleanup EXIT

write_probe() {  # $1 = nom du paquet, $2 = paquet de test
  probe="test/zz_coverage_imports_test.dart"
  {
    echo "// Fichier temporaire généré par scripts/coverage.sh."
    echo "// ignore_for_file: unused_import"
    (cd lib && find . -name '*.dart' | sed 's|^\./||' | sort) \
      | awk -v p="$1" '{ printf "import \047package:%s/%s\047 as i%d;\n", p, $0, NR }'
    echo "import 'package:$2/$2.dart';"
    echo "void main() => test('imports', () {});"
  } > "$probe"
}

# Taux par fichier (les moins couverts) puis total, depuis un rapport lcov.
report() {  # $1 = lcov, $2 = libellé, $3 = seuil
  awk -v label="$2" -v min="$3" -v check="$CHECK" '
    /^SF:/ { f = substr($0, 4); sub(/^.*\/lib\//, "lib/", f) }
    /^DA:/ { split(substr($0, 4), d, ",")
             total[f]++; T++; if (d[2] > 0) { hit[f]++; H++ } }
    END {
      if (T == 0) { print label " : rapport vide" > "/dev/stderr"; exit 1 }
      cmd = "sort -n | head -8"
      for (f in total)
        printf "  %5.1f %%  %5d/%-5d %s\n", 100 * hit[f] / total[f], hit[f], total[f], f | cmd
      close(cmd)
      pct = 100 * H / T
      printf "%s : %.1f %% (%d/%d lignes, seuil %s %%)\n", label, pct, H, T, min
      if (check == "true" && pct < min) {
        printf "✗ couverture %s sous le seuil\n", label > "/dev/stderr"; exit 2
      }
    }' "$1"
}

# La collecte de couverture perd parfois la connexion au service de la VM
# (« Connection closed before full header » ou « Connection reset by peer »)
# au chargement d'un fichier de test : une seule relance, et seulement pour ces
# erreurs.
test_cli() {
  local log=coverage/test.log
  dart test --coverage-path=coverage/cli.lcov -r failures-only 2>&1 \
    | tee "$log" && return 0
  grep -Eq 'Connection (closed before full header|reset by peer)' "$log" \
    || return 1
  echo "↻ collecte interrompue : nouvelle tentative" >&2
  dart test --coverage-path=coverage/cli.lcov -r failures-only
}

status=0
if $RUN_CLI; then
  cd "$PROJECT_DIR"
  mkdir -p coverage
  write_probe sbom_generator test
  test_cli
  cleanup
  echo; echo "Fichiers les moins couverts (CLI) :"
  report coverage/cli.lcov "CLI" "$MIN_CLI" || status=2
fi
if $RUN_GUI; then
  cd "$PROJECT_DIR/gui"
  mkdir -p coverage
  write_probe sbom_generator_gui flutter_test
  flutter test --coverage --coverage-path=coverage/gui.lcov -r failures-only
  cleanup
  echo; echo "Fichiers les moins couverts (GUI) :"
  report coverage/gui.lcov "GUI" "$MIN_GUI" || status=2
fi
exit $status
