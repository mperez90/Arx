#!/bin/sh
# La mayor etiqueta estable (vX.Y.Z o vX.Y.Z.W, sin rc/a/b) del repositorio remoto (revisión 0.1.2, S-H7).
# repo-refresh y repos solo vuelven a firmar o publican esa: quien pueda marcar como «latest» una versión vieja (un
# token con contents:write) o relanzar el workflow de un tag antiguo no consigue que Pages vuelva a servirla.
#   packaging/latest-stable-tag.sh [REMOTO]      (por defecto, origin)
set -eu
git ls-remote --tags "${1:-origin}" 'v*' \
  | awk '{sub("refs/tags/", "", $2); sub("\\^\\{\\}$", "", $2); print $2}' \
  | grep -E '^v[0-9]+(\.[0-9]+){2,3}$' | sort -u -t. -k1.2,1n -k2,2n -k3,3n -k4,4n | tail -n 1
