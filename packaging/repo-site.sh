#!/usr/bin/env bash
# El sitio de Pages de Arx (los repositorios firmados y las declaraciones del mantenedor), el mismo en la publicación
# (ci.yml, job repos) y en el refresco del Valid-Until (repo-refresh.yml): un solo código (tercera revisión de detección).
#
#   ARX_REPO_URL=https://<host>/Arx [ARX_REPO_VALID_DAYS=60] packaging/repo-site.sh ARX_DEB ARX_RPM OUTDIR [STMT_DIR]
#
# N4: Pages se sustituye entero en cada despliegue, así que se publican las declaraciones de TODAS las etiquetas
# (release-statement.py all-from-tags) y sus versiones van firmadas en el índice (Arx-Releases, build-repos.sh). STMT_DIR
# (opcional): declaraciones que aún no están en una etiqueta de este clon (la de la publicación en curso).
# La firma, la de build-repos.sh (ARX_REPO_KEY y ARX_REPO_KEYRING, como siempre).
set -euo pipefail
DEB=${1:?usage: repo-site.sh ARX_DEB ARX_RPM OUTDIR [STMT_DIR]}
RPM=${2:?usage: repo-site.sh ARX_DEB ARX_RPM OUTDIR [STMT_DIR]}
OUT=${3:?usage: repo-site.sh ARX_DEB ARX_RPM OUTDIR [STMT_DIR]}
EXTRA=${4:-}
HERE=$(cd "$(dirname "$0")" && pwd)
ALL=$(mktemp -d)
trap 'rm -rf "$ALL"' EXIT
# las etiquetas con sus mensajes (donde va cada declaración): sin ellas se publicaría un sitio sin declaraciones
git fetch --tags --force --quiet origin
if [ -n "$EXTRA" ] && ls "$EXTRA"/*.json >/dev/null 2>&1; then cp "$EXTRA"/* "$ALL"/; fi
ARX_RELEASES=$(python3 "$HERE/release-statement.py" all-from-tags "$ALL")
echo "versions with a maintainer statement: ${ARX_RELEASES:-none}"
ARX_RELEASES="$ARX_RELEASES" "$HERE/build-repos.sh" "$DEB" "$RPM" "$OUT"
printf '%s\n' '<!doctype html><meta charset="utf-8"><title>Arx packages</title>' \
  '<p>Signed APT and dnf repositories of Arx. Instructions: the manual, section 3.2.</p>' > "$OUT/index.html"
python3 "$HERE/pgp.py" show "$OUT/arx-archive-keyring.asc" | tee "$OUT/FINGERPRINT.txt"
if ls "$ALL"/*.json >/dev/null 2>&1; then
  mkdir -p "$OUT/releases" && cp "$ALL"/* "$OUT/releases/"
fi
if [ -n "$ARX_RELEASES" ]; then
  grep -q "^Arx-Releases: $ARX_RELEASES\$" "$OUT/apt/dists/stable/InRelease" \
    || { echo "the signed index does not list the published statements"; exit 1; }
fi
echo "OK: site in $OUT (statements: ${ARX_RELEASES:-none})"
