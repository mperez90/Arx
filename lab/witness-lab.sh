#!/usr/bin/env bash
# Lab del testigo externo y del registro sellado (0.1.0, fase 3, W8), con Arx de verdad (guardián como root) y un
# testigo de verdad (HTTPS con certificado fijado) en el mismo host:
#   1. emparejar con código de un solo uso y pin; un pin equivocado no pasa;
#   2. el latido llega y lo grave viaja en segundos con su línea del registro;
#   3. recortar el registro: Arx lo anota (sellado) y el testigo lo avisa;
#   4. congelar al guardián (SIGSTOP): el testigo avisa del silencio; al descongelar, de la vuelta;
#   5. una pausa declarada se anuncia; una parada sin anunciar es crítica en el acto;
#   6. un latido con otra firma se rechaza y se avisa;
#   7. la copia del testigo verifica desde el ancla; `arx log verify` ve el recorte.
# En un host Linux, como root (una VM local de Lima o el runner de la CI). Si arx.service corre, se para durante el
# lab y se vuelve a arrancar al final.
#   sudo bash lab/witness-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
W=$(mktemp -d /var/tmp/arx-witness-lab.XXXXXX)
export PYTHONPATH="$PWD/src" ARX_STATE_DIR="$W/state" ARX_CONFIG_DIR="$W/cfg" ARX_LANG=en
PORT=${WITNESS_PORT:-18445}
URL="https://127.0.0.1:$PORT"
PASS=0; FAIL=0
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
step() { printf '\n▸ %s\n' "$1"; }
arx() { python3 -m arx.cli "$@"; }
# el testigo es otra máquina: su servidor corre en su propio cgroup, nunca en el del guardián
apart() { if systemctl show-environment >/dev/null 2>&1; then exec systemd-run --scope --quiet --slice=user.slice "$@"; else exec "$@"; fi; }
witness() { ARX_WITNESS_DIR="$W/witness" ARX_STATE_DIR="$W/wstate" ARX_CONFIG_DIR="$W/wcfg" python3 -m arx.cli "$@"; }
py() { python3 -c "$1"; }
events_have() { grep -q -- "$1" "$W/witness/events.jsonl" 2>/dev/null; }
wait_for() {  # wait_for SEGUNDOS orden… → espera a que la orden salga bien
    local n=$1; shift
    for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done
    return 1
}
copy_has() { grep -q -- "$1" "$W"/witness/agents/*.jsonl 2>/dev/null; }
WAS_ACTIVE=$(systemctl is-active arx 2>/dev/null || true)
GUARD=""; WS=""

cleanup() {
    [ -n "$GUARD" ] && { kill -CONT "$GUARD"; kill "$GUARD"; } 2>/dev/null
    [ -n "$WS" ] && kill "$WS" 2>/dev/null
    pkill -CONT -f '/tmp/arx-wlab-' 2>/dev/null; pkill -f '/tmp/arx-wlab-' 2>/dev/null
    nft delete table inet arx 2>/dev/null
    rm -rf "$W" /tmp/arx-wlab-*
    [ "$WAS_ACTIVE" = active ] && systemctl start arx
}
trap cleanup EXIT
[ "$WAS_ACTIVE" = active ] && systemctl stop arx

step "preparación: Arx configurado (palabra «labword», latido cada 15 s), aprender y sellar; testigo en $URL"
mkdir -p "$ARX_CONFIG_DIR" "$W/witness" "$W/wstate" "$W/wcfg"
py "
from arx import config
config.write_json(config.config_dir() / 'config.json', {'auth_word': config.hash_word('labword'),
                  'witness': {'interval_s': 15}})"
arx learn >/dev/null; arx learn >/dev/null; arx learn --seal >/dev/null
check "base sellada" py "from arx.modules import baseline; import sys; sys.exit(0 if baseline.load()['meta']['sealed'] else 1)"
( export ARX_WITNESS_MIN_SILENT_S=20 ARX_WITNESS_MONITOR_S=2 ARX_WITNESS_DIR="$W/witness" ARX_STATE_DIR="$W/wstate" \
    ARX_CONFIG_DIR="$W/wcfg"; apart python3 -m arx.cli witness serve --listen "127.0.0.1:$PORT" ) > "$W/witness.log" 2>&1 &
WS=$!
check "el testigo arranca con su certificado" wait_for 30 grep -q "certificate pin" "$W/witness.log"
PIN=$(sed -n 's/.*certificate pin \([0-9a-f]\{64\}\).*/\1/p' "$W/witness.log" | head -1)

step "emparejar: código de un solo uso y certificado fijado"
CODE=$(witness witness pair --url "$URL" | sed -n 's/.*(15 minutes): //p')
# emparejar es «configure»: la palabra y después el código, por la entrada estándar (sin la palabra no se intenta
# nada, y lo de abajo no probaría el pin ni el código)
# testigo: negado con un mensaje suyo (no vacío y sin traceback), y no por la palabra
refused_with() {   # $1 = el pin
    local out; out=$(printf 'labword\n%s\n' "$CODE" | python3 -m arx.cli witness add "$URL" --pin "$1" --code-stdin 2>&1) \
        && return 1
    [ -n "$out" ] && ! grep -q -e "Wrong word" -e Traceback <<< "$out"
}
check "un pin equivocado no pasa" refused_with "$(printf '0%.0s' $(seq 64))"
check "emparejado" bash -c "printf 'labword\n%s\n' $CODE | python3 -m arx.cli witness add $URL --pin $PIN --code-stdin | grep -q Paired"
check "el código ya no vale una segunda vez" refused_with "$PIN"

step "el latido llega; lo grave viaja en segundos con su línea del registro"
python3 -m arx.cli guard --enforce --interval 10 > "$W/guard.txt" 2>&1 &
GUARD=$!
check "el guardián anuncia el testigo" wait_for 30 grep -q "external witness: 1 witness" "$W/guard.txt"
check "primer latido aceptado" wait_for 30 bash -c "ARX_WITNESS_DIR=$W/witness python3 -c \"
import sys; from arx.modules import witness_server as ws
a = list(ws.Witness(quiet=True).agents.values())
sys.exit(0 if a and a[0].get('hseq', 0) >= 1 else 1)\""
cp "$(readlink -f "$(command -v sleep)")" /tmp/arx-wlab-dropper
if /tmp/arx-wlab-dropper 0 2>/dev/null; then /tmp/arx-wlab-dropper 600 & else
    cp "$(readlink -f "$(command -v python3)")" /tmp/arx-wlab-dropper
    /tmp/arx-wlab-dropper -c 'import time; time.sleep(600)' & fi
T0=$(date +%s)
check "el incidente del dropper está en la copia del testigo" wait_for 40 copy_has arx-wlab-dropper
echo "    llegó en $(( $(date +%s) - T0 )) s (latido cada 15 s; lo grave no espera)"

step "recortar el registro: Arx lo anota sellado y el testigo lo avisa"
synced() { ARX_WITNESS_DIR=$W/witness python3 -c "
import sys; from arx.modules import logchain, witness_server as ws
a = list(ws.Witness(quiet=True).agents.values())[0]
sys.exit(0 if a['chain'].get('seq') == logchain.head().get('seq') else 1)"; }
check "el testigo tiene todo el registro" wait_for 40 synced
python3 - "$ARX_STATE_DIR/incidents.jsonl" <<'EOF'
import sys
p = sys.argv[1]
rows = open(p, "rb").read().splitlines(keepends=True)
open(p, "wb").write(b"".join(rows[:-1]))
EOF
check "Arx anotó el recorte" wait_for 40 grep -q '"log_tamper"' "$ARX_STATE_DIR/incidents.jsonl"
check "el testigo lo avisa" wait_for 40 events_have "incident log was cut"
check "arx log verify lo ve" bash -c "python3 -m arx.cli log verify | grep -q 'Arx noted'"

step "congelar al guardián (SIGSTOP): el testigo avisa del silencio; al descongelar, de la vuelta"
kill -STOP "$GUARD"
check "el testigo avisa del silencio" wait_for 90 events_have "SILENT since"
kill -CONT "$GUARD"
check "y de la vuelta" wait_for 40 events_have "back after"

step "pausa declarada: se anuncia; parada sin anunciar: crítica en el acto"
printf 'labword\n' | python3 -m arx.cli witness pause 5m --reason "lab de mantenimiento" >/dev/null 2>&1
check "pausa anunciada por el testigo" wait_for 20 events_have "pause declared"
python3 -m arx.cli witness pause --end >/dev/null
kill "$GUARD"; wait "$GUARD" 2>/dev/null; GUARD=""
SERVICE_RESULT=signal EXIT_CODE=killed EXIT_STATUS=TERM python3 -m arx.cli service stopped >/dev/null 2>&1
check "parada sin anunciar: crítica" wait_for 20 events_have "Arx STOPPED"

step "un latido con otra firma se rechaza y se avisa"
py "
import json, os
from arx import consensus
from arx.modules import witness
aid = witness.agent_id(witness.public_hex())
beat = {'v': 1, 'type': 'beat', 'agent': aid, 'hseq': 10**9}
t = witness.settings()['targets'][0]
r = witness.post(t['url'], t['pin'], '/v1/beat', {'agent': aid, 'sealed': consensus.seal(beat, os.urandom(32))})
print('    respuesta', r.get('_status'))"
check "rechazado y avisado" wait_for 10 events_have "signature that is not"

step "la copia del testigo verifica desde el ancla (sin roturas; el recorte, anotado)"
check "copia sin roturas de cadena ni sellos falsos" bash -c "ARX_WITNESS_DIR=$W/witness python3 -c \"
import sys; from arx.modules import witness_server as ws
w = ws.Witness(quiet=True); a = list(w.agents)[0]; r = w.verify_copy(a)
print('    copia:', r['lines'], 'líneas,', r['mac_ok'], 'sellos comprobados,', len(r['tampers']), 'manipulación anotada')
sys.exit(0 if not r['problems'] and r['mac_ok'] >= 2 and len(r['tampers']) >= 1 else 1)\""

printf '\n%s pasan · %s fallan\n' "$PASS" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
    echo "── testigo ──"; tail -n 30 "$W/witness.log" | cut -c1-220
    echo "── eventos del testigo ──"; tail -n 30 "$W/witness/events.jsonl" 2>/dev/null | cut -c1-260
    echo "── guardián ──"; tail -n 30 "$W/guard.txt" | cut -c1-220
    echo "── arx witness status ──"; python3 -m arx.cli witness status 2>&1 | cut -c1-220
fi
[ "$FAIL" -eq 0 ]
