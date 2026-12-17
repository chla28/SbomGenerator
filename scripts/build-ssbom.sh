#!/usr/bin/env bash
# build-ssbom.sh — Produit `ssbom`, le CLI SbomGenerator en UN SEUL fichier
# exécutable, à copier tel quel sur une autre machine Linux.
#
# Ce n'est pas un binaire « statique » au sens strict : Dart ne sait pas lier
# musl. L'exécutable embarque le moteur Dart et le code compilé, et ne dépend
# que de la glibc de la machine (libc, libm, libdl, libpthread), présente sur
# toute distribution courante. Aucun Dart, aucun dossier annexe.
#
# Usage : ./scripts/build-ssbom.sh
# Produit : dist/ssbom et dist/ssbom.sha256
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${ROOT}/dist"

command -v dart >/dev/null || { echo "Erreur : dart introuvable dans le PATH." >&2; exit 1; }

VERSION="$(sed -n 's/^version:[[:space:]]*\(.*\)$/\1/p' "${ROOT}/pubspec.yaml" | head -1 | cut -d+ -f1)"
[[ -n "$VERSION" ]] || { echo "Erreur : pubspec.yaml illisible." >&2; exit 1; }

echo "▶ Résolution des dépendances…"
(cd "$ROOT" && { dart pub get --offline >/dev/null 2>&1 || dart pub get >/dev/null; })

echo "▶ Compilation (dart compile exe)…"
mkdir -p "$OUT"
(cd "$ROOT" && dart compile exe bin/sbom_generator.dart -o "${OUT}/ssbom" 2>&1 | sed 's/^/  /')
chmod +x "${OUT}/ssbom"

echo "▶ Contrôles…"
# Seules les bibliothèques de base de la glibc sont admises.
BAD="$(ldd "${OUT}/ssbom" | awk '{print $1}' | grep -vE '^(linux-vdso|/lib64/ld-linux|libc\.so|libm\.so|libdl\.so|libpthread\.so|librt\.so)' || true)"
if [[ -n "$BAD" ]]; then
  echo "Erreur : dépendances inattendues :" >&2
  echo "$BAD" >&2
  exit 1
fi
GLIBC_MIN="?"
if command -v objdump >/dev/null; then
  GLIBC_MIN="$(objdump -T "${OUT}/ssbom" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 | sed 's/GLIBC_//')"
fi
# Lancé sans aucun environnement : rien ne doit manquer.
GOT="$(env -i "${OUT}/ssbom" --version)"
[[ "$GOT" == "sbom_generator ${VERSION}" ]] || { echo "Erreur : version « ${GOT} », attendu « sbom_generator ${VERSION} »." >&2; exit 1; }

(cd "$OUT" && sha256sum ssbom >ssbom.sha256)
echo ""
echo "  ✓ ${OUT}/ssbom  ($(du -h "${OUT}/ssbom" | cut -f1), glibc ≥ ${GLIBC_MIN}, $(uname -m))"
echo "  ✓ ${OUT}/ssbom.sha256"
echo ""
echo "Copie sur une autre machine : scp dist/ssbom machine:~/bin/"
