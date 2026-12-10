#!/bin/bash
# D2 · Publica el canal revisado (A): firma la lista de vacunas revisadas con la llave maestra del Llavero (macOS pide
# «Permitir»), con el serial siguiente al del último paquete publicado, lo verifica contra la pública que lleva Arx y
# lo sube al NAS de una vez (los hosts nunca ven un paquete a medias). Guarda el anterior en history/.
#
#   ~/Library/Application Support/arx-vaccines/feed/vaccines.json      las vacunas revisadas (una lista JSON)
#   ~/Library/Application Support/arx-vaccines/feed/feed.signed.json   el último publicado (de ahí sale el serial)
#   ~/Library/Application Support/arx-vaccines/renew.conf               NAS_SSH (y NAS_PUBLIC si no es el de serie)
#
# Lo que se añada al final pasa a `feed.py build`: --revoke ID (retira una vacuna), --revoke-decoy-key HEX (retira la
# llave de un señuelo comprometido: sus paquetes dejan de valer en todos los hosts).
set -euo pipefail
DIR="$HOME/Library/Application Support/arx-vaccines"
FEED="$DIR/feed"
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=/dev/null
source "$DIR/renew.conf"
NAS_PUBLIC="${NAS_PUBLIC:-/volume2/docker/volumes/arx-vaccines/public}"
PY=""
for c in ${PYTHON:-} /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [[ -x "$c" ]] && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || { echo "no hay Python ≥ 3.10"; exit 1; }
[[ -s "$FEED/vaccines.json" ]] || { echo "falta $FEED/vaccines.json (una lista JSON; [] si no hay ninguna)"; exit 1; }
PUB=$("$PY" -c 'import sys; sys.path.insert(0, sys.argv[1]); from arx.modules.vaccines import ASL_PUBKEY; print(ASL_PUBKEY)' \
      "$HERE/../../src")
[[ "$PUB" =~ ^[0-9a-f]{64}$ ]] || { echo "Arx no lleva una pública válida (ASL_PUBKEY)"; exit 1; }
OUT=$(mktemp "$FEED/feed.XXXXXX")
trap 'rm -f -- "$OUT"' EXIT
PREV=()
[[ -s "$FEED/feed.signed.json" ]] && PREV=(--previous "$FEED/feed.signed.json" --pubkey "$PUB")
# ${PREV[@]+…}: con set -u, el bash 3.2 de macOS da un array vacío por variable sin definir
"$PY" "$HERE/feed.py" build --vaccines "$FEED/vaccines.json" ${PREV[@]+"${PREV[@]}"} --keychain --out "$OUT" "$@"
"$PY" "$HERE/feed.py" verify --pubkey "$PUB" "$OUT" >/dev/null   # lo que va a salir, comprobado como un host
# shellcheck disable=SC2086
ssh $NAS_SSH "cat > '$NAS_PUBLIC/feed.signed.json.part' && mv '$NAS_PUBLIC/feed.signed.json.part' '$NAS_PUBLIC/feed.signed.json'" \
    < "$OUT"
mkdir -p "$FEED/history"
[[ -s "$FEED/feed.signed.json" ]] && cp -p "$FEED/feed.signed.json" "$FEED/history/feed.$(date -u +%Y%m%dT%H%M%SZ).json"
mv "$OUT" "$FEED/feed.signed.json"
trap - EXIT
"$PY" "$HERE/feed.py" verify --pubkey "$PUB" "$FEED/feed.signed.json" | "$PY" -c 'import json, sys
d = json.load(sys.stdin)
print("canal revisado publicado: serial", d["serial"], "·", len(d["vaccines"]), "vacuna(s) ·", len(d["revoked"]), "retirada(s)")'
