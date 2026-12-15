#!/bin/bash
# 0.1.2 · lim-confianza (L3-3) · Vuelve a firmar la lista de revocaciones de la maestra (Llavero de este Mac) con una
# caducidad nueva (14 días) y la publica por las DOS vías: en el NAS (los paquetes la llevan dentro) y en el relevo de
# la red (Worker), que no pasa por el NAS. Así un NAS comprometido no puede retener una revocación, y si alguien
# retiene las dos vías, los Arx dejan de aplicar los canales delegados cuando vence la última lista que tienen.
# Lo lanza launchd cada 3 días (com.adsyslabs.arx-vaccines-revocations): con el Mac apagado hasta 11 días no pasa nada.
#
# Configuración (renew.conf, la misma de renew-delegation.sh):
#   REVOCATIONS=<ruta de la lista vigente en este Mac>          (obligatoria)
#   NAS_SSH=…                                                     (ya está)
#   NAS_REVOCATIONS_PATH=/volume2/docker/volumes/arx-vaccines/state/revocations.json
#   RELAY_URL=https://telemetry.adsyslabs.com/network/v1/revocations
#   RELAY_NET=prod
set -euo pipefail
DIR="$HOME/Library/Application Support/arx-vaccines"
CONF="$DIR/renew.conf"
LOG="$DIR/revocations.log"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR"
exec >>"$LOG" 2>&1
echo "── $(date -u +%FT%TZ)"
# shellcheck source=/dev/null
source "$CONF"
[[ -n "${REVOCATIONS:-}" && -f "$REVOCATIONS" ]] || { echo "falta REVOCATIONS (la lista vigente)"; exit 1; }
PY=""
for c in ${PYTHON:-} /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [[ -x "$c" ]] && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || { echo "no hay Python ≥ 3.10"; exit 1; }
TMP=$(mktemp "$DIR/revocations.XXXXXX")
trap 'rm -f -- "$TMP"' EXIT
STATUS=0
"$PY" "$HERE/feed.py" revocations --keychain --previous "$REVOCATIONS" --out "$TMP" --valid-days 14 \
    --ledger "$DIR/revoked-keys.json" --publish "${RELAY_URL:-https://telemetry.adsyslabs.com/network/v1/revocations}" \
    --net "${RELAY_NET:-prod}" || STATUS=1
# la lista nueva vale aunque el relevo no contestara: se guarda y va al NAS igualmente
if [[ -s "$TMP" ]]; then
  cp "$TMP" "$REVOCATIONS"
  if [[ -n "${NAS_REVOCATIONS_PATH:-}" ]]; then
    # shellcheck disable=SC2086
    ssh $NAS_SSH "cat > '$NAS_REVOCATIONS_PATH.part' && mv '$NAS_REVOCATIONS_PATH.part' '$NAS_REVOCATIONS_PATH'" \
      < "$TMP" || STATUS=1
  fi
fi
exit "$STATUS"
