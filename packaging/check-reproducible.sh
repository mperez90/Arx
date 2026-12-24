#!/usr/bin/env bash
# ¿Lo que se publica sale de este commit? (revisión 0.1.2, 05-A7). Reconstruye arx.pyz, el .deb y el .rpm desde una
# copia limpia del commit (git archive: nada sin versionar), en otra ruta, con otra umask, otra zona horaria y otro
# idioma, y los compara byte a byte con los de PUBLISHED_DIR (los de build-package, los que van a la release). También
# comprueba que el arx.pyz de dentro del .deb y del .rpm es el mismo que el suelto. Si algo difiere, diffoscope (si
# está) dice dónde, y sale con 1.
#
#   packaging/check-reproducible.sh dist
# Requiere: git, python3, dpkg-deb, rpmbuild, rpm2cpio y cpio.
set -euo pipefail
PUB=$(cd "${1:?usage: check-reproducible.sh PUBLISHED_DIR}" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SRC="$W/somewhere/else/arx-rebuild"
mkdir -p "$SRC"
(umask 077; git -C "$ROOT" archive --format=tar HEAD | tar -x -C "$SRC")
(
  cd "$SRC"
  umask 077
  export TZ=Pacific/Kiritimati LC_ALL=C.UTF-8 LANG=C.UTF-8
  python3 packaging/build-pyz.py dist/arx.pyz
  ARX_PYZ=dist/arx.pyz bash packaging/build-deb.sh >/dev/null
  ARX_PYZ=dist/arx.pyz bash packaging/build-rpm.sh >/dev/null
)
fail=0
for f in arx.pyz arx_all.deb arx.noarch.rpm; do
  a=$(sha256sum < "$PUB/$f" | cut -d' ' -f1)
  b=$(sha256sum < "$SRC/dist/$f" | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then
    echo "✓ $f reproducible ($a)"
  else
    echo "✗ $f differs: published $a, rebuilt $b"
    fail=1
    # lo reconstruido, junto al repositorio, para que diffoscope diga dónde (en la CI, fuera del constructor)
    mkdir -p "$ROOT/dist-rebuild"
    cp "$SRC/dist/$f" "$ROOT/dist-rebuild/$f"
    if command -v diffoscope >/dev/null 2>&1; then
      diffoscope --text - "$PUB/$f" "$SRC/dist/$f" 2>&1 | head -n 200 || true
    fi
  fi
done
# el mismo arx.pyz dentro de los dos paquetes que el que se publica suelto
dpkg-deb --fsys-tarfile "$PUB/arx_all.deb" | tar -xO ./usr/lib/arx/arx.pyz > "$W/deb.pyz"
(cd "$W" || exit 1; rpm2cpio "$PUB/arx.noarch.rpm" | cpio -i --quiet --to-stdout ./usr/lib/arx/arx.pyz > "$W/rpm.pyz")
for p in deb rpm; do
  if cmp -s "$W/$p.pyz" "$PUB/arx.pyz"; then echo "✓ the .$p carries the published arx.pyz"
  else echo "✗ the arx.pyz inside the .$p is not the published one"; fail=1; fi
done
exit "$fail"
