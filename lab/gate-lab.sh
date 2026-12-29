#!/usr/bin/env bash
# Lab del gate (0.1.0, fase 3, W5) con el kernel de verdad (fanotify de permiso) y systemd:
#   1. observar: un servicio que ejecuta desde /dev/shm y /tmp corre, y queda anotado lo que se habría denegado;
#   2. prevenir: el mismo servicio ya no puede (EACCES antes de correr); tu sesión sí; lo permitido sí;
#   3. lo del sistema nunca espera: 2000 exec de /bin/true con el gate y sin él tardan lo mismo;
#   4. gate congelado (SIGSTOP) o muerto (SIGKILL): /usr/bin sigue al instante, nada se queda esperando y systemd
#      (WatchdogSec) lo repone;
#   5. avalancha: un servicio con muchas costumbres denegadas → lo anota como de uno solo y sigue impidiendo;
#   6. 20 arranques y paradas con exec a la vez: ninguno se cuelga (lo que dejó sin red hosts en 0.0.9.1);
#   6b. parar (SIGTERM) o morir (SIGKILL) con una apertura de /etc/shadow sin contestar: sale en segundos y la apertura
#      pasa (revisión 0.1.2, gatefix: lo que colgaba la VM con `arx protect on`);
#   7. el guardián convierte lo decidido en hallazgos;
#   8. ficheros sensibles: el gate captura quién abre /etc/shadow (siempre permite); con el guardián CONGELADO, sudo y
#      los inicios de sesión no esperan (el guardián ya no retiene aperturas: 2026-12-08, sudo colgado 15 min).
# Como root en un host Linux con systemd (VM de Lima o el runner de la CI).
#   sudo bash lab/gate-lab.sh                    (ARX_LAB_LANG=es: el gate, el guardián y las órdenes en español)
# El gate corre como en un servidor: el arx.pyz de este árbol en su ruta, la unidad arx-gate que escribe Arx y las carpetas
# del sistema (las órdenes con cuenta solo aceptan como gate al proceso principal de arx-gate.service, con la orden y el
# entorno que Arx le pone). Por eso se niega a empezar donde ya hay un Arx instalado, una unidad de Arx o sus carpetas.
set -uo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
arx_here() {   # ¿hay aquí un Arx instalado o una unidad de Arx? (dice cuál)
    local u d
    for u in arx.service arx-gate.service arx-dnsearly.service; do
        systemctl cat "$u" >/dev/null 2>&1 && { echo "unidad $u"; return 0; }
    done
    for d in /etc/systemd/system /run/systemd/system /run/systemd/transient /lib/systemd/system /usr/lib/systemd/system; do
        for u in "$d"/arx.service "$d"/arx-gate.service "$d"/arx.service.d "$d"/arx-gate.service.d; do
            [ -e "$u" ] && { echo "$u"; return 0; }
        done
    done
    for d in /usr/lib/arx /etc/arx /var/lib/arx; do [ -e "$d" ] && { echo "$d"; return 0; }; done
    command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' arx 2>/dev/null | grep -q ' installed' \
        && { echo "paquete deb arx"; return 0; }
    command -v rpm >/dev/null 2>&1 && rpm -q arx >/dev/null 2>&1 && { echo "paquete rpm arx"; return 0; }
    return 1
}
if HERE=$(arx_here); then echo "gate-lab: aquí ya hay Arx ($HERE); solo corre en un host sin Arx"; exit 2; fi
LAB_LANG=${ARX_LAB_LANG:-en}
W=$(mktemp -d /var/tmp/arx-gate-lab.XXXXXX)
LAB_T0=$(date '+%Y-%m-%d %H:%M:%S')
unset PYTHONPATH ARX_STATE_DIR ARX_CONFIG_DIR ARX_RUN_DIR
export ARX_LANG=$LAB_LANG
SRC="$PWD/src" STATE=/var/lib/arx CFG=/etc/arx PYZ=/usr/lib/arx/arx.pyz
PASS=0; FAIL=0
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
step() { printf '\n▸ %s\n' "$1"; }
py() { PYTHONPATH="$SRC" python3 -c "$1"; }
GATE_UNIT=arx-gate
SCRIPT_SHM=/dev/shm/arxlab-run.sh
SCRIPT_TMP=/tmp/arxlab-dir/run.sh
mkdir -p /tmp/arxlab-dir
printf '#!/bin/sh\necho ran\n' > "$SCRIPT_SHM"; chmod 755 "$SCRIPT_SHM"
printf '#!/bin/sh\necho ran\n' > "$SCRIPT_TMP"; chmod 755 "$SCRIPT_TMP"

BREAK_CONF="/etc/default/motd-news /etc/e2scrub.conf"
break_undo() {   # deja la configuración de esos servicios como estaba
    local f
    for f in $BREAK_CONF; do [ -e "$W/$(basename "$f").antes" ] && mv -f "$W/$(basename "$f").antes" "$f"; done
    rm -f /etc/cron.d/arxlab /etc/logrotate.d/arxlab /var/log/arxlab.log* /run/arxlab-ran.*
}
cleanup() {
    break_undo
    systemctl kill -s CONT arx 2>/dev/null; systemctl stop arx 2>/dev/null; systemctl reset-failed arx 2>/dev/null
    nft delete table inet arx 2>/dev/null
    systemctl kill -s CONT "$GATE_UNIT" 2>/dev/null
    systemctl stop "$GATE_UNIT" 2>/dev/null
    systemctl reset-failed "$GATE_UNIT" 2>/dev/null
    drop_unit_file
    rm -f /etc/systemd/system/arx.service /etc/systemd/system/arx.slice /etc/systemd/system/arx-maintenance.slice
    systemctl stop arxlab-ne 2>/dev/null; rm -f /etc/systemd/system/arxlab-ne.service
    rm -rf /etc/systemd/system/arxlab-ne.service.d; systemctl daemon-reload 2>/dev/null
    rm -rf "$W" /usr/lib/arx /run/arx "$STATE" "$CFG" /tmp/arxlab-dir "$SCRIPT_SHM" /dev/shm/arxlab-*
}
trap cleanup EXIT
install -d -m 755 /usr/lib/arx
python3 packaging/build-pyz.py "$W/arx.pyz" >/dev/null && install -m 644 "$W/arx.pyz" "$PYZ" || { echo "gate-lab: no se pudo hacer el arx.pyz"; exit 2; }

# con las órdenes de verdad, como lo hace quien administra: una cuenta (arx setup --answers), el guardián que ya corrió
# con --enforce (lo pide arx gate prevent) y arx gate on|observe|prevent|off|allow, con la cuenta lo que la pide
ACCT=labadmin
KEY="una clave larga del laboratorio del gate"
PY=$(python3 -c 'import sys; print(sys.executable)')
arx() { "$PY" -I -S "$PYZ" "$@"; }
( umask 077; printf '{"lang": "%s", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
    "$LAB_LANG" "$ACCT" "$KEY" > "$W/answers.json" )
arx setup --answers "$W/answers.json" >"$W/setup.log" 2>&1 || { echo "  ✗ arx setup --answers"; tail -5 "$W/setup.log"; }
rm -f "$W/answers.json"
arx guard --once --enforce >/dev/null 2>&1
code() {   # un código nuevo de la cuenta (uno por ventana de 30 s), con el secreto de su fichero de alta
    local w; w=$(( $(date +%s) / 30 ))
    if [ "$w" = "$(cat "$W/win" 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
    echo "$w" > "$W/win"
    python3 -c "import base64, hmac, hashlib, struct, re
s = re.search('secret=([A-Z2-7]+)', open('$CFG/enroll-$ACCT.txt').read()).group(1)
h = hmac.new(base64.b32decode(s), struct.pack('>Q', $w), hashlib.sha1).digest(); o = h[-1] & 15
print(str((struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6))"
}
acct() { local c; c=$(code); printf '%s\n%s\n' "$KEY" "$c" | ARX_ACCOUNT="$ACCT" arx "$@" 2>&1; }
allowed() { ALLOW=$1 py "import os, sys; from arx.modules import gate
sys.exit(0 if any(a.get('path') == os.environ['ALLOW'] for a in gate.settings()['allow']) else 1)"; }
not_allowed() { ! allowed "$1"; }
tampered() { local n; n=$(grep -c self_state_tampered "$STATE/gate_events.jsonl" 2>/dev/null); echo "${n:-0}"; }
mode_now() { py "from arx.modules import gate; print(gate.settings()['mode'])"; }
gate_journal() { journalctl -u "$GATE_UNIT" --since "$LAB_T0" --no-pager -o cat 2>/dev/null; }
lab_stop() {   # lo que no dejó lo pedido: el texto entero y el final del gate, y aquí se acaba (un fallo, claro)
    fail "$1"; sed 's/^/      | /' <<<"$2"
    echo "      ── gate ──"; gate_journal | tail -n 15 | cut -c1-220 | sed 's/^/      /'
    printf '\n%s pasan · %s fallan\n' "$PASS" "$FAIL"; exit 1
}
gate_mode() {  # gate_mode MODO [PATRÓN]: con el gate en marcha (lo que pide cuenta lo comprueba él); comprueba que
               # la orden dejó el modo (y lo permitido) pedido
    local now out=""; now=$(mode_now)
    case "$1" in
        observe) if [ "$now" = off ]; then out=$(arx gate on 2>&1); elif [ "$now" != observe ]; then out=$(acct gate observe); fi ;;
        prevent) out=$(acct gate prevent --force) ;;
        off) [ "$now" = off ] || out=$(acct gate off) ;;
    esac
    [ -n "$out" ] && tail -1 <<<"$out" | sed 's/^/    | /'
    now=$(mode_now)
    [ "$now" = "$1" ] || lab_stop "arx gate $1: el modo sigue en $now" "$out"
    if [ -n "${2:-}" ]; then
        out=$(acct gate allow "$2"); tail -1 <<<"$out" | sed 's/^/    | /'
        allowed "$2" || lab_stop "arx gate allow $2: no quedó permitido" "$out"
    fi
}
drop_unit_file() {   # la unidad que escribe Arx: aquí no había ninguna (arx_here)
    if [ -e /etc/systemd/system/arx-gate.service ] || ls /etc/systemd/system/*.wants/arx-gate.service >/dev/null 2>&1; then
        systemctl disable arx-gate.service >/dev/null 2>&1
        rm -f /etc/systemd/system/arx-gate.service /etc/systemd/system/*.wants/arx-gate.service
        systemctl daemon-reload
    fi
}
start_gate() {   # la unidad que escribe Arx (la primera vez la pone aquí, con la orden de este arx.pyz)
    systemctl stop "$GATE_UNIT" 2>/dev/null; systemctl reset-failed "$GATE_UNIT" 2>/dev/null
    [ -e /etc/systemd/system/arx-gate.service ] || { py "from arx.modules import gate; raise SystemExit(not gate.install_unit('$PY -I -S $PYZ'))" \
        && systemctl daemon-reload; }
    systemctl start "$GATE_UNIT"
}
gate_pid() { systemctl show -p MainPID --value "$GATE_UNIT"; }
as_service() {  # as_service NOMBRE ORDEN… → la ejecuta un servicio (system.slice) y devuelve su salida
    local name=$1; shift
    timeout 20 systemd-run --unit="arxlab-$name-$RANDOM" --wait --pipe --quiet -p Environment=LANG=C "$@" 2>&1
}
as_session() { timeout 20 systemd-run --scope --slice=user.slice --quiet "$@" 2>&1; }
has() { grep -qi -- "$1" <<<"$2"; }
# el kernel contesta a un FAN_DENY con EPERM («Operation not permitted»)
denied_not_ran() { grep -qiE "not permitted|permission denied" <<<"$1" && ! grep -q '^ran' <<<"$1"; }

step "observar: lo que un servicio ejecuta desde zonas escribibles corre y queda anotado"
start_gate   # antes de la orden: arx gate reinicia arx-gate.service, que tiene que ser este
gate_mode observe
start_gate
check "el gate arranca (Type=notify: marcó sus zonas)" bash -c "systemctl is-active -q $GATE_UNIT"
gate_journal | grep "Arx gate" | sed 's/^/    /'
OUT=$(as_service shm "$SCRIPT_SHM"); echo "    servicio → $OUT"
check "corrió" has ran "$OUT"
OUT=$(as_service tmp "$SCRIPT_TMP"); echo "    servicio (/tmp) → $OUT"
check "y desde /tmp también corrió" has ran "$OUT"
sleep 6
check "anotado como «habría denegado»" bash -c "grep -q would_deny '$STATE/gate_events.jsonl'"

step "prevenir: el servicio ya no puede; tu sesión sí; lo permitido sí"
gate_mode prevent "/dev/shm/arxlab-allowed*"
start_gate
# lanzado por una shell del sistema (que sí corre): el script es lo que el kernel deniega, y la shell lo cuenta
OUT=$(as_service shm2 /bin/sh -c "$SCRIPT_SHM; echo rc=\$?"); echo "    servicio → $OUT"
check "denegado antes de correr (EPERM)" denied_not_ran "$OUT"
OUT=$(as_service tmp2 /bin/sh -c "$SCRIPT_TMP; echo rc=\$?"); echo "    servicio (/tmp) → $OUT"
check "también desde /tmp" denied_not_ran "$OUT"
OUT=$(as_session "$SCRIPT_SHM"); echo "    sesión → $OUT"
check "tu sesión sí lo ejecuta" has ran "$OUT"
cp "$SCRIPT_SHM" /dev/shm/arxlab-allowed.sh
OUT=$(as_service allowed /dev/shm/arxlab-allowed.sh); echo "    permitido → $OUT"
check "lo permitido corre" has ran "$OUT"
OUT=$(as_service sys /bin/echo ran-system); echo "    /bin/echo → $OUT"
check "lo del sistema corre" has ran-system "$OUT"

step "lo del sistema nunca espera: 2000 exec de /bin/true con el gate y sin él"
T_ON=$(python3 - <<'EOF'
import subprocess, time
t = time.monotonic()
for _ in range(2000):
    subprocess.run(["/bin/true"])
print(round(time.monotonic() - t, 2))
EOF
)
systemctl stop "$GATE_UNIT"
T_OFF=$(python3 - <<'EOF'
import subprocess, time
t = time.monotonic()
for _ in range(2000):
    subprocess.run(["/bin/true"])
print(round(time.monotonic() - t, 2))
EOF
)
echo "    con gate ${T_ON}s · sin gate ${T_OFF}s"
check "misma velocidad (±50 % y +1 s)" python3 -c "import sys; sys.exit(0 if $T_ON <= $T_OFF * 1.5 + 1 else 1)"

step "gate congelado y gate muerto: nada se queda esperando"
start_gate
sleep 1
kill -STOP "$(gate_pid)"
T0=$(date +%s.%N)
as_service frozen-sys /bin/echo ok >/dev/null
T_SYS=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
echo "    /bin/echo con el gate congelado: ${T_SYS}s"
check "lo del sistema no espera al gate congelado" python3 -c "import sys; sys.exit(0 if $T_SYS < 3 else 1)"
T0=$(date +%s.%N)
OUT=$(as_service frozen-shm "$SCRIPT_SHM")
T_SHM=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
echo "    /dev/shm con el gate congelado: ${T_SHM}s → $OUT"
check "nada espera más que el watchdog de systemd (WatchdogSec=10s)" python3 -c "import sys; sys.exit(0 if $T_SHM < 17 else 1)"
check "y systemd lo mató por el watchdog" bash -c "journalctl -u $GATE_UNIT --since '$LAB_T0' --no-pager | grep -qi watchdog"
start_gate
sleep 1
( sleep 1; kill -9 "$(gate_pid)" ) &
T0=$(date +%s.%N)
kill -STOP "$(gate_pid)"
OUT=$(as_service killed "$SCRIPT_SHM")
T_K=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
echo "    gate muerto con un exec esperando: ${T_K}s → $OUT"
check "nada se queda esperando a un gate muerto" python3 -c "import sys; sys.exit(0 if $T_K < 5 else 1)"

step "avalancha: uno solo con más de 20 costumbres denegadas en un minuto se sigue parando, y se avisa junto"
start_gate
gate_mode prevent
start_gate
sleep 1
for i in $(seq 25); do cp -p "$SCRIPT_SHM" "/dev/shm/arxlab-storm-$i.sh"; done
OUT=$(as_service storm /bin/sh -c 'for f in /dev/shm/arxlab-storm-*.sh; do "$f"; done')
echo "    25 programas distintos de un servicio → $(grep -c '^ran' <<<"$OUT") corrieron, $(grep -ciE 'not permitted|permission denied' <<<"$OUT") denegados"
# testigo: las 25 negativas se cuentan en la misma salida
check "los 25 se deniegan" bash -c "[ \"\$(grep -ciE 'not permitted|permission denied' <<<\"\$1\")\" = 25 ] && ! grep -q '^ran' <<<\"\$1\"" _ "$OUT"
sleep 6
check "y lo anota como de uno solo" bash -c "grep -q '\"storm\"' '$STATE/gate_events.jsonl'"
check "el resto sigue funcionando" bash -c "[ \"\$1\" = fine ]" _ "$(as_service after /bin/echo fine)"
check "y el gate sigue impidiendo" py "
import sys; from arx.modules import gate; sys.exit(0 if gate.effective_mode() == 'prevent' else 1)"
rm -f /dev/shm/arxlab-storm-*.sh

step "20 arranques y paradas con exec a la vez: ninguno se cuelga"
start_gate
gate_mode prevent
BAD=0; ROUNDS=0
for i in $(seq 20); do
    ROUNDS=$((ROUNDS + 1))
    start_gate
    T0=$(date +%s.%N)
    for j in $(seq 20); do /bin/true; done
    as_service loop$i "$SCRIPT_SHM" >/dev/null
    systemctl stop "$GATE_UNIT"
    D=$(python3 -c "import time; print(time.time() - $T0)")
    python3 -c "import sys; sys.exit(0 if $D < 10 else 1)" || { BAD=$((BAD + 1)); echo "    vuelta $i: ${D}s"; }
done
# testigo: las 20 vueltas corrieron de verdad
check "20/20 sin cuelgue ($ROUNDS vueltas)" bash -c "[ '$BAD' -eq 0 ] && [ '$ROUNDS' = 20 ]"
check "y en modo prevent de verdad" py "
import json, sys; sys.exit(0 if json.load(open('$STATE/gate_state.json')).get('mode') == 'prevent' else 1)"

step "parar o morir con una apertura retenida sin contestar: el gate nunca se cuelga (gatefix)"
# Revisión 0.1.2: `arx protect on` colgaba la VM. El gate moría con alguien esperando su respuesta a una apertura de
# /etc/shadow y el núcleo soltaba antes su grupo de notificación con marca de sistema de ficheros (la de los datos):
# un hilo en D en fsnotify_destroy_group para siempre. Aquí, con el gate congelado (no contesta), un `cat /etc/shadow`
# queda esperando; después, SIGTERM (systemctl stop, que manda también SIGCONT) o SIGKILL. Son dos medidas: la apertura
# pasa enseguida (menos de 2 s: nadie espera a que el gate acabe de irse), y el proceso se va en lo que promete su unidad
# (12 s, STOP_TOTAL_S; lo que tarda es el núcleo soltando sus programas). Si se colgara, el `timeout 30` del cat (su
# espera sí se puede matar) lo deshace.
start_gate
gate_mode observe
systemctl stop "$GATE_UNIT"
gone() { python3 -c "
import os, sys
try:
    tids = os.listdir('/proc/$1/task')
except OSError:
    sys.exit(0)
sys.exit(0 if all(open(f'/proc/$1/task/{t}/stat').read().rsplit(')', 1)[1].split()[0] in 'ZX' for t in tids) else 1)
" 2>/dev/null; }
BAD=0; ROUNDS=0; TIMES=""
for i in $(seq 10); do
    ROUNDS=$((ROUNDS + 1))
    start_gate
    sleep 1
    P=$(gate_pid)
    kill -STOP "$P"
    rm -f "$W/open.rc" "$W/open.at"
    ( timeout 30 cat /etc/shadow >/dev/null; RC=$?; date +%s.%N > "$W/open.at"; echo $RC > "$W/open.rc" ) &
    OPENER=$!
    sleep 0.5
    T0=$(date +%s.%N)
    if [ $((i % 2)) = 1 ]; then HOW=SIGTERM; timeout 25 systemctl stop "$GATE_UNIT"
    else HOW=SIGKILL; systemctl kill -s KILL "$GATE_UNIT"; fi
    for _ in $(seq 250); do gone "$P" && break; sleep 0.1; done
    D=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
    wait "$OPENER"
    RC=$(cat "$W/open.rc" 2>/dev/null)
    O=$(python3 -c "print(round($(cat "$W/open.at" 2>/dev/null || echo 0) - $T0, 2))")
    TIMES="$TIMES ${O}/${D}"
    # antes de pedir la parada no puede haber terminado (O > 0): si no, no estaba retenida y no se ha probado nada
    if ! python3 -c "import sys; sys.exit(0 if 0 < $O < 2 and $D < 12 else 1)" || [ "$RC" != 0 ]; then
        BAD=$((BAD + 1)); echo "    vuelta $i ($HOW): salió en ${D}s, la apertura terminó a los ${O}s con rc=${RC:-?}"
    fi
    systemctl stop "$GATE_UNIT" 2>/dev/null; systemctl reset-failed "$GATE_UNIT" 2>/dev/null
done
echo "    apertura/salida (s):$TIMES"
# testigo: las 10 vueltas corrieron de verdad, cada una con su apertura retenida hasta la parada
check "10/10 (SIGTERM y SIGKILL): la apertura pendiente pasa en menos de 2 s y el gate se va en menos de 12 ($ROUNDS vueltas)" \
    bash -c "[ '$BAD' -eq 0 ] && [ '$ROUNDS' = 10 ]"

step "ficheros sensibles: el gate captura quién abre /etc/shadow; un guardián congelado no retiene nada"
start_gate
gate_mode off
start_gate
sleep 1
as_service shadow /bin/cat /etc/shadow >/dev/null
check "el gate anotó la lectura con su servicio" bash -c "sleep 6; grep -q 'arxlab-shadow' '$STATE/gate_files.jsonl' && grep -q '/etc/shadow' '$STATE/gate_files.jsonl'"
arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1
arx learn --seal >/dev/null 2>&1
# el gate que arranca rechazando un cambio hecho a mano con él parado (afloja: amplía lo permitido) y con lo sellado:
# sigue vivo y sigue siendo él quien captura las aperturas; el guardián que arranca entonces no abre grupo propio
systemctl stop "$GATE_UNIT"
# con el gate parado, arx gate allow no escribe nada (es el gate quien comprueba la cuenta) ni deja nada de qué acusarse
OUT=$(acct gate allow "/tmp/arxlab-parado*"); echo "    | $(tail -1 <<<"$OUT")"
check "arx gate allow con el gate parado no escribe nada" not_allowed "/tmp/arxlab-parado*"
TAMPERED0=$(tampered)
start_gate
sleep 5
check "y al volver el gate no se acusa de nada" test "$(tampered)" = "$TAMPERED0"
systemctl stop "$GATE_UNIT"
py "
from arx import config
c = config.load_config_disk() or {}
c.setdefault('gate', {})['allow'] = list((c.get('gate') or {}).get('allow') or []) + [{'path': '/tmp/arxlab-a-mano*'}]
config.write_json(config.config_path(), c)"
start_gate
check "el gate rechaza lo escrito a mano con él parado" bash -c "for _ in \$(seq 30); do grep -q self_state_tampered '$STATE/gate_events.jsonl' 2>/dev/null && exit 0; sleep 1; done; exit 1"
# actúa (--enforce): el gate solo impide si Arx actúa, y más abajo se vuelve a poner en prevent
# el guardián corre como en un servidor, en arx.service: el gate solo escucha lo que le contesta su proceso principal
py "from arx.modules import service
done, failed = service.place_units({**service._slice_texts(), service.UNIT_PATH: service.unit_text('$PY -I -S $PYZ', True)})
raise SystemExit(bool(failed))"
systemctl daemon-reload; systemctl start arx
GUARD=$(systemctl show -p MainPID --value arx)
guard_says() { journalctl -u arx --since "$LAB_T0" --no-pager -o cat 2>/dev/null | grep -F "$SENS"; }
SENS=$(py "from arx.i18n import tr; print(tr('  sensitive files: {mode}', mode='').strip())")
for _ in $(seq 60); do guard_says >/dev/null && break; sleep 1; done
echo "    guardián: $(guard_says | sed 's/^ *//')"
check "con arx-gate, el guardián no abre grupo propio" has "$SENS arx-gate (" "$(guard_says)"
kill -STOP "$GUARD"
T0=$(date +%s.%N)
as_service shadow2 /bin/cat /etc/shadow >/dev/null
T_F=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
echo "    leer /etc/shadow con el guardián congelado: ${T_F}s"
check "nada espera al guardián congelado" python3 -c "import sys; sys.exit(0 if $T_F < 3 else 1)"
kill -CONT "$GUARD"
systemctl stop "$GATE_UNIT"
sleep 35   # un barrido: el guardián ve que el gate no está y abre su grupo de NOTIFICACIÓN
kill -STOP "$GUARD"
T0=$(date +%s.%N)
as_service shadow3 /bin/cat /etc/shadow >/dev/null
T_N=$(python3 -c "import time; print(round(time.time() - $T0, 2))")
echo "    sin gate y con el guardián congelado: ${T_N}s"
check "sin gate, tampoco (notificación)" python3 -c "import sys; sys.exit(0 if $T_N < 3 else 1)"
kill -CONT "$GUARD"

step "algo general rompe varios servicios de paquete a la vez: esos se miran y no se paran; lo demás se sigue impidiendo"
start_gate
gate_mode prevent
start_gate   # con el modo nuevo desde el arranque, sin contar con cuándo lo relee
for u in motd-news e2scrub_all logrotate cron; do
    printf '#!/bin/sh\necho ran >> %s\n' "/run/arxlab-ran.$u" > "/dev/shm/arxlab-$u.sh"; chmod 755 "/dev/shm/arxlab-$u.sh"
done
for f in $BREAK_CONF; do cp -p "$f" "$W/$(basename "$f").antes"; done
echo '/dev/shm/arxlab-motd-news.sh' >> /etc/default/motd-news
echo '/dev/shm/arxlab-e2scrub_all.sh' >> /etc/e2scrub.conf
printf '* * * * * root /dev/shm/arxlab-cron.sh\n' > /etc/cron.d/arxlab
printf '/var/log/arxlab.log {\n  size 1\n  rotate 1\n  firstaction\n    /dev/shm/arxlab-logrotate.sh\n  endscript\n}\n' > /etc/logrotate.d/arxlab
break_round() { echo x >> /var/log/arxlab.log; for u in motd-news e2scrub_all logrotate; do systemctl start "$u.service" 2>/dev/null; done; }
break_round
# testigo: la siguiente exige break_open, que el gate solo apunta tras denegar a varios servicios
check "al principio se deniegan" bash -c "! ls /run/arxlab-ran.* 2>/dev/null | grep -q ."
break_open() { grep -q '"break_open"' "$STATE/gate_events.jsonl"; }
for _ in $(seq 180); do break_open && break; sleep 1; done
check "el guardián contesta de quién son y el gate pasa a mirarlos" break_open
break_round
check "y ya funcionan" bash -c "[ -s /run/arxlab-ran.motd-news ] && [ -s /run/arxlab-ran.e2scrub_all ] && [ -s /run/arxlab-ran.logrotate ]"
# por una shell del sistema, que cuenta lo que el kernel deniega (systemd-run solo lo deja en el journal)
OUT=$(as_service aparte /bin/sh -c "$SCRIPT_SHM; echo rc=\$?"); echo "    otro servicio → $OUT"
check "lo que no es de esos servicios se sigue denegando" denied_not_ran "$OUT"
break_undo

# lo que decidió el gate lo convierte el guardián en incidentes en un barrido: se le deja seguir hasta que estén (con
# la máquina cargada, su primer barrido completo puede llegar después de lo anterior); como mucho 3 min
gate_incidents() { grep -q gate_denied "$STATE/incidents.jsonl" 2>/dev/null \
    && grep -q gate_would_deny "$STATE/incidents.jsonl" && grep -q gate_avalanche "$STATE/incidents.jsonl"; }
for _ in $(seq 180); do gate_incidents && break; sleep 1; done
check "el guardián es el mismo desde que arrancó" test "$(systemctl show -p MainPID --value arx)" = "$GUARD"
systemctl stop arx; GUARD=""
gate_mode observe   # lo que sigue es del kernel: el gate no lo impide
start_gate          # y desde ya: el que corre relee el modo cada pocos segundos

step "NoExecPaths (la propuesta de arx proposals): el kernel lo para, sin Arx en medio"
cat > /etc/systemd/system/arxlab-ne.service <<UNIT
[Service]
ExecStart=/bin/sh -c '$SCRIPT_TMP; echo rc=\$?; sleep 600'
UNIT
# lo que escribió esta pasada del servicio (su invocación), no las de antes
ne_says() {
  local inv out
  inv=$(systemctl show -p InvocationID --value arxlab-ne) || return 1
  [ -n "$inv" ] || return 1
  out=$(journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID="$inv" 2>/dev/null) || return 1
  grep -qiE "$1" <<<"$out" || { sed 's/^/    dijo: /' <<<"$out"; return 1; }
}
systemctl daemon-reload; systemctl restart arxlab-ne; sleep 2
check "sin la propuesta, el servicio ejecuta desde /tmp" ne_says '^ran'
# el perfil se aprende en días y solo lo escribe Arx: aquí se pone el mismo drop-in que pone la propuesta, y se retira con
# su orden de verdad
NE_CONF=$(py "from arx.modules import noexec; print(noexec.dropin_path('arxlab-ne.service'))")
install -d -m 755 "$(dirname "$NE_CONF")"
py "from arx.modules import noexec; print(noexec.dropin_text('arxlab-ne.service'), end='')" > "$NE_CONF"
systemctl daemon-reload
systemctl restart arxlab-ne; sleep 2
check "con ella (tras reiniciarlo), el kernel lo deniega" ne_says 'permission denied'   # EACCES, del montaje; el gate contesta EPERM
NE_HAD=no; [ -s "$NE_CONF" ] && NE_HAD=yes
acct proposals revert noexec:arxlab-ne.service | tail -1 | sed 's/^/    | /'
# testigo: el drop-in estaba y tenía contenido justo antes de la orden
check "la orden de deshacerla quita su drop-in" bash -c "[ '$NE_HAD' = yes ] && [ ! -e '$NE_CONF' ]"
systemctl restart arxlab-ne; sleep 2
check "y al deshacerla vuelve a poder" ne_says '^ran'
systemctl stop arxlab-ne; rm -f /etc/systemd/system/arxlab-ne.service; systemctl daemon-reload

step "el guardián convierte lo decidido en hallazgos"
# el guardián del paso anterior ya los leyó (por cursor) y los registró como incidentes
check "incidentes del gate (denegado, habría denegado, avalancha)" py "
import sys
text = open('$STATE/incidents.jsonl').read()
kinds = {k for k in ('gate_denied', 'gate_would_deny', 'gate_avalanche') if k in text}
print('    ', sorted(kinds))
sys.exit(0 if len(kinds) == 3 else 1)"

printf '\n%s pasan · %s fallan\n' "$PASS" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
    echo "── gate ──"; gate_journal | tail -n 40 | cut -c1-220
    echo "── guardián ──"; journalctl -u arx --since "$LAB_T0" --no-pager -o cat 2>/dev/null | tail -n 25 | cut -c1-220
    echo "── eventos ──"; tail -n 20 "$STATE/gate_events.jsonl" 2>/dev/null | cut -c1-240
fi
[ "$FAIL" -eq 0 ]
