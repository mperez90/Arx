#!/bin/bash
# D2 · Renueva las delegaciones del NAS: la llave maestra (Llavero de este Mac) autoriza 30 días más a la llave de los
# señuelos y, si está configurada, a la de la autoridad de la red (rc11), con UNA sola lectura de la maestra: macOS
# pide «Permitir» una vez. Lo lanza launchd cada 20 días (com.adsyslabs.arx-vaccines-renew). Si nadie lo permite, no
# pasa nada grave: al caducar, esos canales se cierran solos.
#
# Configuración en ~/Library/Application Support/arx-vaccines/renew.conf:
#   NAS_PUB=<pública de la llave del NAS (64 hex)>
#   NAS_SSH="-i ~/.ssh/nas_telemetria -o IdentitiesOnly=yes -o BatchMode=yes claudeadmin@100.115.95.36"
#   NAS_PATH=/volume2/docker/volumes/arx-vaccines/state/delegation.json
# Y, para la red de Arx (opcional; sin NETWORK_PUB todo queda como antes):
#   NETWORK_PUB=<pública de la llave «red» (64 hex)>
#   NETWORK_PATH=/volume2/docker/volumes/arx-red/delegation/network-delegation.json
#   NETWORK_SSH=…            solo si la autoridad no está en el NAS (por defecto, NAS_SSH)
# Y, para la firma del relevo (opcional; sin RELAY_PUB todo queda como antes):
#   RELAY_PUB=<pública de la llave del relevo (64 hex), `feed.py relay-keygen`>
#   RELAY_DELEGATION_URL=…   por defecto, https://telemetry.adsyslabs.com/network/v1/relay-delegation
#   RELAY_FROM=2027-01-20T00:00:00+00:00   desde cuándo cada Arx exige esa firma: cuando el relevo lleve
#                            14 días con la migración 0007 y todos los servidores de la red tengan la 0.1.3
#                            (`authority.py status`, `versions`). Una vez publicada solo puede adelantarse.
# Y, para quien revisa los casos con vetos (opcional; su llave está en el Llavero de este Mac, `feed.py network-keys`):
#   REVIEWER_PUB=<pública de la llave de revisión (64 hex)>
#   REVIEWER_PATH=/volume2/docker/volumes/arx-red/delegation/reviewer-delegation.json   (por NETWORK_SSH, o NAS_SSH)
# Y, opcional, la lista de revocaciones firmada vigente (REVOCATIONS=<ruta>). Con ella o sin ella, una llave retirada
# nunca se renueva: feed.py lee además el historial de llaves retiradas de esta carpeta (revoked-keys.json, lo apunta
# `feed.py revocations`) y falla sin escribir nada (0.1.2, verificación final).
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
# la red: un dato mal no puede dejar sin renovar los señuelos; se salta, se dice y se sale con error al final
STATUS=0
NETWORK_PUB="${NETWORK_PUB:-}"
if [[ -n "$NETWORK_PUB" ]] && ! [[ "$NETWORK_PUB" =~ ^[0-9a-f]{64}$ && -n "${NETWORK_PATH:-}" ]]; then
  echo "NETWORK_PUB no válida o falta NETWORK_PATH: la delegación de la red no se renueva"
  NETWORK_PUB=""
  STATUS=1
fi
RELAY_PUB="${RELAY_PUB:-}"
if [[ -n "$RELAY_PUB" ]] && ! [[ "$RELAY_PUB" =~ ^[0-9a-f]{64}$ ]]; then
  echo "RELAY_PUB no válida: la delegación del relevo no se renueva"
  RELAY_PUB=""
  STATUS=1
fi
REVIEWER_PUB="${REVIEWER_PUB:-}"
if [[ -n "$REVIEWER_PUB" ]] && ! [[ "$REVIEWER_PUB" =~ ^[0-9a-f]{64}$ && -n "${REVIEWER_PATH:-}" ]]; then
  echo "REVIEWER_PUB no válida o falta REVIEWER_PATH: la delegación de quien revisa no se renueva"
  REVIEWER_PUB=""
  STATUS=1
fi
# Arx pide Python ≥ 3.10 y el /usr/bin/python3 de macOS es 3.9: el de renew.conf (PYTHON=…) o el primero que valga.
PY=""
for c in ${PYTHON:-} /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [[ -x "$c" ]] && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || { echo "no hay Python ≥ 3.10"; exit 1; }
SERIAL=$(( $(cat "$DIR/serial" 2>/dev/null || echo 0) + 1 ))
NETWORK_SERIAL=$(( $(cat "$DIR/network-serial" 2>/dev/null || echo 0) + 1 ))
RELAY_SERIAL=$(( $(cat "$DIR/relay-serial" 2>/dev/null || echo 0) + 1 ))
REVIEWER_SERIAL=$(( $(cat "$DIR/reviewer-serial" 2>/dev/null || echo 0) + 1 ))
TMP=$(mktemp "$DIR/delegation.XXXXXX")
NETWORK_TMP=$(mktemp "$DIR/network-delegation.XXXXXX")
RELAY_TMP=$(mktemp "$DIR/relay-delegation.XXXXXX")
REVIEWER_TMP=$(mktemp "$DIR/reviewer-delegation.XXXXXX")
trap 'rm -f -- "$TMP" "$NETWORK_TMP" "$RELAY_TMP" "$REVIEWER_TMP"' EXIT
NETWORK_ARGS=()
if [[ -n "$NETWORK_PUB" ]]; then
  NETWORK_ARGS=(--network-pub "$NETWORK_PUB" --network-serial "$NETWORK_SERIAL" --network-out "$NETWORK_TMP")
  [[ -z "${RELAY_FROM:-}" ]] || NETWORK_ARGS+=(--relay-from "$RELAY_FROM")
fi
RELAY_ARGS=()
if [[ -n "$RELAY_PUB" ]]; then
  RELAY_ARGS=(--relay-pub "$RELAY_PUB" --relay-serial "$RELAY_SERIAL" --relay-out "$RELAY_TMP" --relay-publish
              "${RELAY_DELEGATION_URL:-https://telemetry.adsyslabs.com/network/v1/relay-delegation}")
fi
REVIEWER_ARGS=()
if [[ -n "$REVIEWER_PUB" ]]; then
  REVIEWER_ARGS=(--reviewer-pub "$REVIEWER_PUB" --reviewer-serial "$REVIEWER_SERIAL" --reviewer-out "$REVIEWER_TMP")
fi
# ${A[@]+…}: con set -u, el bash 3.2 de macOS da un array vacío por variable sin definir
REV_ARGS=()
if [[ -n "${REVOCATIONS:-}" ]]; then
  REV_ARGS=(--revocations "$REVOCATIONS")
fi
RC=0
"$PY" "$HERE/feed.py" renew --keychain --days 30 --decoy-pub "$NAS_PUB" --decoy-serial "$SERIAL" --decoy-out "$TMP" \
    --ledger "$DIR/revoked-keys.json" ${NETWORK_ARGS[@]+"${NETWORK_ARGS[@]}"} ${REV_ARGS[@]+"${REV_ARGS[@]}"} \
    ${RELAY_ARGS[@]+"${RELAY_ARGS[@]}"} ${REVIEWER_ARGS[@]+"${REVIEWER_ARGS[@]}"} || RC=$?
# 3: todo firmado, pero el relevo no aceptó la suya; el NAS se renueva igual y se sale con error al final
[[ "$RC" == 0 || "$RC" == 3 ]] || exit "$RC"
if [[ -n "$RELAY_PUB" ]]; then
  if [[ "$RC" == 0 ]]; then
    echo "$RELAY_SERIAL" > "$DIR/relay-serial"
    echo "delegación del relevo $RELAY_SERIAL entregada (30 días)"
  else
    echo "el relevo no aceptó su delegación: sigue con la que tenía"
    STATUS=1
  fi
fi
# shellcheck disable=SC2086
ssh $NAS_SSH "cat > '$NAS_PATH.part' && mv '$NAS_PATH.part' '$NAS_PATH'" < "$TMP"
echo "$SERIAL" > "$DIR/serial"
echo "delegación $SERIAL subida al NAS (30 días)"
if [[ -n "$NETWORK_PUB" ]]; then
  # shellcheck disable=SC2086
  ssh ${NETWORK_SSH:-$NAS_SSH} "cat > '$NETWORK_PATH.part' && mv '$NETWORK_PATH.part' '$NETWORK_PATH'" < "$NETWORK_TMP"
  echo "$NETWORK_SERIAL" > "$DIR/network-serial"
  echo "delegación de la red $NETWORK_SERIAL subida (30 días)"
fi
if [[ -n "$REVIEWER_PUB" ]]; then
  # shellcheck disable=SC2086
  ssh ${NETWORK_SSH:-$NAS_SSH} "cat > '$REVIEWER_PATH.part' && mv '$REVIEWER_PATH.part' '$REVIEWER_PATH'" < "$REVIEWER_TMP"
  echo "$REVIEWER_SERIAL" > "$DIR/reviewer-serial"
  echo "delegación de quien revisa $REVIEWER_SERIAL subida (30 días)"
fi
exit "$STATUS"
