#!/bin/bash
# D2 · Renueva la delegación del canal de los señuelos: la llave maestra (Llavero de este Mac) autoriza 30 días más a la
# llave del NAS. Lo lanza launchd cada 20 días (com.adsyslabs.arx-vaccines-renew); macOS pide «Permitir» al leer la
# llave maestra. Si nadie lo permite, no pasa nada grave: al caducar, el canal de los señuelos se cierra solo.
#
# Configuración en ~/Library/Application Support/arx-vaccines/renew.conf:
#   NAS_PUB=<pública de la llave del NAS (64 hex)>
#   NAS_SSH="-i ~/.ssh/nas_telemetria -o IdentitiesOnly=yes -o BatchMode=yes claudeadmin@100.115.95.36"
#   NAS_PATH=/volume2/docker/volumes/arx-vaccines/state/delegation.json
set -euo pipefail
DIR="$HOME/Library/Application Support/arx-vaccines"
CONF="$DIR/renew.conf"
LOG="$DIR/renew.log"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR"
exec >>"$LOG" 2>&1
echo "── $(date -u +%FT%TZ)"
# shellcheck source=/dev/null
source "$CONF"
[[ "$NAS_PUB" =~ ^[0-9a-f]{64}$ ]] || { echo "NAS_PUB no válida"; exit 1; }
# Arx pide Python ≥ 3.10 y el /usr/bin/python3 de macOS es 3.9: el de renew.conf (PYTHON=…) o el primero que valga.
PY=""
for c in ${PYTHON:-} /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [[ -x "$c" ]] && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || { echo "no hay Python ≥ 3.10"; exit 1; }
SERIAL=$(( $(cat "$DIR/serial" 2>/dev/null || echo 0) + 1 ))
TMP=$(mktemp "$DIR/delegation.XXXXXX")
trap 'rm -f -- "$TMP"' EXIT
"$PY" "$HERE/feed.py" delegate --keychain --decoy-pub "$NAS_PUB" --days 30 --serial "$SERIAL" --out "$TMP"
# shellcheck disable=SC2086
ssh $NAS_SSH "cat > '$NAS_PATH.part' && mv '$NAS_PATH.part' '$NAS_PATH'" < "$TMP"
echo "$SERIAL" > "$DIR/serial"
echo "delegación $SERIAL subida al NAS (30 días)"
