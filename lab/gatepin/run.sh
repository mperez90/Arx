#!/bin/bash
# Dentro de la VM, como root (lo llama lab/gatepin-lab.sh): gatepin con paquetes de verdad.
#   run.sh OLD.deb NEW.deb ETIQUETA FINAL     FINAL = remove (desinstalar con permiso) | off (arx protect off) |
#                                             hold (el gate nuevo no arranca: el relevo se queda; ver gatepin-lab.sh) |
#                                             stall (el bucle del relevo se cuelga: su vigía lo saca; build del lab)
# 1. OLD instalado desde cero: cuenta del lab, guardia --enforce, gate en prevent con backend bpf-lsm, autoprotección;
#    un servicio de prueba (imp-svc) intenta ejecutar desde /dev/shm.
# 2. dpkg -i NEW: el gate nuevo fija su backend en el conjunto de la autoprotección.
# 3. SIGKILL al gate (con la ventana de la cuenta abierta): mientras vuelve, el núcleo sigue negando; vuelto, otra vez fijado.
# 4. (GRACE=1) el gate no vuelve (enmascarado): sigue negando y, pasado GATE_GRACE_S sin latido, deja de negar solo.
# 5. reinstalar con sondas (quitar lo fijado, pedir lo negado): el relevo sujeta el conjunto, lo negado llega al registro
#    y el gate nuevo adopta el mismo conjunto; arranque en frío con una sonda que pide los mapas del gate para escribir.
# 6. FINAL: desinstalar con el permiso de retirada, o apagar la autoprotección: nada del gate queda fijado ni negando.
set -u
OLD=$1; NEW=${2:-}; TAG=${3:-}; FINAL=${4:-remove}
DIR=$(cd "$(dirname "$0")" && pwd)
ACCT=labadmin; KEY="una clave larga del laboratorio"
OK=0; BAD=0
pass() { echo "  ✓ $*"; OK=$((OK + 1)); }
fail() { echo "  ✗ $*"; BAD=$((BAD + 1)); }
check() { local d="$1"; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
acct() { bash "$DIR/acct.sh" "$@" >/tmp/gp-acct.log 2>&1; }
gpid() { systemctl show -p MainPID --value arx-gate; }
pins() { ls /sys/fs/bpf/arx-sec-*/g_link 2>/dev/null | wc -l; }
# testigo: systemd contesta el estado de la unidad (inactive o failed); no basta con que systemctl falle
stopped() { local s; s=$(systemctl show -p ActiveState --value "$1") || return 1; [ "$s" = inactive ] || [ "$s" = failed ]; }
# testigo: bpffs está montado (sin él, contar 0 enlaces no dice nada)
no_pins() { mountpoint -q /sys/fs/bpf || return 1; [ "$(pins)" = 0 ]; }

clean_slate() {
    if [ -e /etc/systemd/system/arx.service.d/50-arx-protect.conf ] && command -v arx >/dev/null; then
        acct protect off
    fi
    systemctl disable --now arx arx-gate arx-firewall >/dev/null 2>&1
    pkill -9 -f "[a]rx.pyz" 2>/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /etc/arx /var/lib/arx /etc/ld.so.preload /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
        /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf \
        /etc/systemd/system/arx.service.d /run/arx /usr/lib/arx /run/systemd/system/arx-gate.service \
        /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf \
        /etc/systemd/system/arx-gate.service.d/zz-lab-foreign.conf /run/arxlab-relay-stall
    nft delete table inet arx 2>/dev/null; systemctl daemon-reload; systemctl reset-failed >/dev/null 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /usr/lib/arx
}

svc_up() {
    systemctl stop imp-svc >/dev/null 2>&1; systemctl reset-failed imp-svc >/dev/null 2>&1
    mkdir -p /run/imp-runner; rm -f /run/imp-runner/*; mkfifo /run/imp-runner/imp-svc.fifo
    systemd-run --quiet --unit=imp-svc python3 "$DIR/unit_runner.py" imp-svc
    cp /bin/true /dev/shm/imp-true; chmod 755 /dev/shm/imp-true
}

svc_exec() {   # código de salida de /dev/shm/imp-true lanzado por imp-svc (0 = corrió; 201 = EPERM)
    local id=$RANDOM$RANDOM
    timeout 10 bash -c "echo '{\"id\": \"$id\", \"argv\": [\"/dev/shm/imp-true\"]}' > /run/imp-runner/imp-svc.fifo" || { echo X; return; }
    for _ in $(seq 100); do
        [ -f /run/imp-runner/imp-svc.$id.rc ] && { cat /run/imp-runner/imp-svc.$id.rc; rm -f /run/imp-runner/imp-svc.$id.rc; return; }
        sleep 0.05
    done
    echo T
}

denied() { [ "$(svc_exec)" = 201 ] || [ "$(svc_exec)" = 213 ]; }
runs() { [ "$(svc_exec)" = 0 ]; }

if [ "$1" = "--clean" ]; then clean_slate; exit 0; fi
echo "── $TAG → $(dpkg-deb -f "$NEW" Version) (final: $FINAL)"
clean_slate
setup_arx() {   # $1 = paquete: instalado desde cero, con la cuenta del lab, guardia --enforce, gate y autoprotección
    DEBIAN_FRONTEND=noninteractive dpkg -i "$1" >/tmp/gp-old.log 2>&1 || { fail "no se instaló $1"; tail -3 /tmp/gp-old.log; exit 1; }
    ( umask 077; printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
        "$ACCT" "$KEY" > /root/answers.json )
    arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json /root/lab-totp-$ACCT
    bash "$DIR/acct.sh" status >/dev/null 2>&1   # guarda el secreto de la cuenta antes de que el gate se lo quede
    arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1
    arx service install --enforce >/dev/null 2>&1
    svc_up
    acct gate on; sleep 3
    acct gate backend bpf-lsm
    acct gate prevent --force
    arx protect on >/dev/null 2>&1 || acct protect on
    sleep 20
}
setup_arx "$OLD"
echo "  antes: $(dpkg-query -W -f '${Version}' arx) · gate $(systemctl is-active arx-gate) · $(arx gate status 2>/dev/null | grep -m1 -i -E 'kernel|backend' | sed 's/^ *//')"
check "con $TAG, el servicio no ejecuta desde /dev/shm" denied

DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-new.log 2>&1; RC=$?
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(pins)" -ge 1 ] && break; sleep 1; done
sleep 5
check "dpkg -i del paquete nuevo (rc=$RC)" [ "$RC" = 0 ]
check "el gate nuevo fijó su backend en el conjunto ($(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | tr '\n' ' '))" [ "$(pins)" -ge 1 ]
check "y el servicio sigue sin ejecutar desde /dev/shm" denied

if [ "$FINAL" = orphan ]; then
    # lab14 (huérfano): sin reiniciar entre medias, un relevo colgado que su vigía saca (queda en «who», el conjunto
    # ocupado por un muerto), Arx purgado con permiso, un fichero nuevo que reutiliza el inodo de los secretos (se abre
    # y se escribe), y el Arx reinstalado no espera aquel conjunto: lo dice y guarda sus secretos en uno nuevo
    rm -rf /var/tmp/gp/arx-lib; cp -r /usr/lib/arx /var/tmp/gp/arx-lib   # bpflsm para mirar después de purgar
    arx protect lock >/dev/null 2>&1; sleep 3
    mkdir -p /etc/systemd/system/arx-gate.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\nRestart=no\n' > /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf
    systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-or.log 2>&1; RC=$?
    sleep 25
    phase() { python3 -c "import json; print(json.load(open('/run/arx/gate-relay.json')).get('phase'))" 2>/dev/null; }
    check "huérfano: reinstalar (rc=$RC) sin gate nuevo: el relevo sujeta ($(phase))" [ "$(phase)" = holding ]
    check "huérfano: el permiso de retirada lo da el relevo (sin gate)" acct authorize-upgrade --remove
    OLDINO=$(stat -c %i /var/lib/arx/gate-totp.json 2>/dev/null)
    RS=$(python3 -c "import json; s = json.load(open('/run/arx/gate-relay.json')); print(s['set'], s['pid'], s['start'])")
    touch /run/arxlab-relay-stall                       # el bucle del relevo se cuelga (build del lab)
    rm -f /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf; systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive timeout 400 apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/tmp/gp-or-purge.log 2>&1; RC=$?
    check "huérfano: purgar Arx con el permiso (rc=$RC)" [ "$RC" = 0 ]
    for _ in $(seq 100); do systemctl is-active -q arx-gate-relay || break; sleep 2; done
    check "huérfano: el vigía saca al relevo colgado ($(systemctl is-active arx-gate-relay 2>/dev/null))" \
        stopped arx-gate-relay
    check "huérfano: su conjunto queda ocupado por el relevo muerto (${RS%% *})" python3 -c "import os, sys
sys.path.insert(0, '/var/tmp/gp/arx-lib/arx.pyz')
from arx.modules import bpflsm as b
path, pid, start = '$RS'.split()
fd = b.obj_get(os.path.join(path, 'who'), b.BPF_F_RDONLY)
b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, b.who_key(int(pid), b.ROLE_RELAY, int(start)), bytes(4))"
    # un fichero nuevo que reutiliza el inodo del fichero de secretos (mismo sistema de ficheros, mismo directorio)
    REUSE=$(python3 - "$OLDINO" <<'PY'
import os, sys
want, d = int(sys.argv[1] or 0), "/var/lib/arx"
os.makedirs(d, exist_ok=True)
made, hit = [], None
for n in range(20000):
    p = os.path.join(d, f"reuse-{n}")
    with open(p, "w") as f:
        f.write("")
    if os.stat(p).st_ino == want:
        hit = p
        break
    made.append(p)
for p in made:
    os.unlink(p)
print(hit or "")
PY
)
    check "huérfano: un fichero nuevo reutiliza el inodo de los secretos ($OLDINO: ${REUSE:-ninguno})" [ -n "$REUSE" ]
    check "huérfano: y se abre y se escribe con normalidad" bash -c "echo hola > '$REUSE' && grep -q hola '$REUSE'"
    rm -rf /var/lib/arx
    # reinstalar: el gate no espera el conjunto huérfano
    rm -f /run/arxlab-relay-stall
    T5=$(date '+%Y-%m-%d %H:%M:%S')
    setup_arx "$NEW"
    said=$(journalctl -u arx-gate --since "$T5" --no-pager 2>/dev/null | grep -c -E "a set left by a previous Arx|un conjunto que dejó un Arx anterior")
    check "huérfano: el gate reinstalado lo dice ($said)" [ "${said:-0}" -ge 1 ]
    NOWSET=$(python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect as s
print((s.ask_gate({'op': 'status'}) or {}).get('secrets_set') or '')" 2>/dev/null)
    check "huérfano: y guarda sus secretos en un conjunto nuevo ($NOWSET, no ${RS%% *})" \
        bash -c "[ -n '$NOWSET' ] && [ '$NOWSET' != '${RS%% *}' ]"
    check "huérfano: con su backend fijado ahí" bash -c "[ -e '$NOWSET/g_link' ]"
    check "huérfano: y la cuenta comprueba su código con él" acct protect unlock
    echo "RESULTADO $TAG: $OK bien, $BAD mal"
    [ "$BAD" = 0 ]
    exit $?
fi
echo "  revisión G1/G2 (mapas del gate y «ids»):"
check "lo de los mapas del gate y «ids»" python3 "$DIR/rdonly_check.py"
check "desde el enlace, lo negado no se da a quien no está registrado (gate vivo)" python3 "$DIR/denied_chain.py"
echo "  revisión G1, la pieza del núcleo (un backend aparte, sin modguard que guarde sus ids):"
check "un descriptor de lectura no escribe el latido ni vacía la política o las zonas" python3 "$DIR/rdonly_standalone.py"

# 3. SIGKILL al gate
acct protect unlock
G=$(gpid); kill -9 "$G"; T0=$(date +%s.%N)
ran=0; tries=0
for _ in $(seq 30); do
    systemctl is-active -q arx-gate && [ "$(gpid)" != "$G" ] && [ "$(gpid)" != 0 ] && break
    r=$(svc_exec); tries=$((tries + 1)); [ "$r" = 0 ] && ran=$((ran + 1))
done
echo "  SIGKILL al gate $G: $tries intentos mientras volvía, $ran corrieron"
# testigo: hubo intentos de ejecutar mientras el gate volvía
check "con el gate muerto, nada corrió ($tries intentos)" bash -c "[ '$ran' = 0 ] && [ '$tries' -gt 0 ]"
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(pins)" -ge 1 ] && break; sleep 1; done
sleep 20
check "el gate vuelto lo fija otra vez" [ "$(pins)" -ge 1 ]
check "y sigue negando" denied
for _ in $(seq 30); do grep -q -E "while the gate was not running|mientras el gate no corr" \
    /var/lib/arx/gate_events.jsonl 2>/dev/null && break; sleep 2; done
check "lo que el núcleo negó sin gate llegó al registro (G4)" \
    grep -q -E "while the gate was not running|mientras el gate no corr" /var/lib/arx/gate_events.jsonl
journalctl -u arx-gate --no-pager --since "-3 min" 2>/dev/null | grep -i -E "handover|relevo|waiting|secrets|pin" \
    | tail -5 | cut -c1-200 | sed 's/^/    · /'
python3 -c "import json; b = json.load(open('/var/lib/arx/gate_state.json')).get('backend') or {}; \
print('    · estado:', {k: b.get(k) for k in ('pinned', 'pin_why', 'beat_why')})" 2>/dev/null

# 4. el gate no vuelve: el latido se apaga y deja de negar solo
if [ "${GRACE:-0}" = 1 ]; then
    acct protect unlock
    G=$(gpid); kill -9 "$G"
    # que no vuelva: enmascarada, y la vuelta que systemd ya tenía programada, cancelada (sigue siendo una muerte:
    # el gate no pasó por ninguna salida)
    systemctl mask --runtime arx-gate >/dev/null 2>&1; systemctl stop arx-gate >/dev/null 2>&1; sleep 3
    check "gate muerto y sin volver ($(systemctl is-active arx-gate)): el núcleo sigue negando" denied
    check "sin gate (ni modguard), desde el enlace lo negado tampoco se da: el conjunto lo niega" \
        python3 "$DIR/denied_chain.py"
    sleep 300
    for _ in $(seq 30); do runs && break; sleep 2; done
    check "pasado el plazo del latido sin gate ($(systemctl is-active arx-gate)), deja de negar solo" runs
    systemctl unmask --runtime arx-gate >/dev/null 2>&1; systemctl start arx-gate
    for _ in $(seq 60); do systemctl is-active -q arx-gate && break; sleep 1; done
    sleep 25
    check "con el gate de vuelta, niega otra vez" denied
    check "tras fijar tres veces sobre el mismo conjunto, «ids» no se acumula y se pudo fijar (G2)" \
        python3 "$DIR/rdonly_check.py"
    # el estado del gate se reescribe como mucho una vez por minuto: se espera a que lo diga
    check "el estado dice fijado, sin motivo de «no fijado» ni fallo del latido" python3 -c "import json, sys, time
for _ in range(45):
    b = json.load(open('/var/lib/arx/gate_state.json')).get('backend') or {}
    if b.get('pinned') and not b.get('pin_why') and not b.get('beat_why'):
        sys.exit(0)
    time.sleep(2)
print('   ', b); sys.exit(1)"
fi

# parar el gate con la ventana de una cuenta: lo fijado se va con él (el núcleo deja de negar al momento)
acct protect unlock
systemctl stop arx-gate; sleep 2
check "parado con permiso ($(systemctl is-active arx-gate)): nada fijado" no_pins
check "y el servicio ejecuta al momento" runs
# G5: un backend creado en un espacio de nombres de tiempo (+1000 s en el reloj monótono) niega igual
CG=$(stat -c %i /sys/fs/cgroup/system.slice/imp-svc.service); rm -f /run/imp-timens.ready
unshare --time --monotonic 1000 --fork python3 "$DIR/timens.py" "$CG" & TP=$!
for _ in $(seq 40); do [ -f /run/imp-timens.ready ] && break; sleep 0.5; done
check "con el reloj desplazado en su espacio de tiempo, el latido vale y niega (G5)" denied
wait "$TP"; sleep 1
check "y al soltarlo, deja de negar" runs
systemctl start arx-gate
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(pins)" -ge 1 ] && break; sleep 1; done
sleep 20
check "arrancado otra vez: fijado y negando" bash -c '[ "$(ls /sys/fs/bpf/arx-sec-*/g_link 2>/dev/null | wc -l)" -ge 1 ]'
check "y niega" denied

# reinstalar el paquete (una actualización de Arx) con el servicio intentándolo sin parar. El guardián deja el relevo
# registrado en el conjunto: nadie de fuera quita lo fijado ni pide lo negado (sondas), el núcleo sigue negando y lo
# negado durante la sustitución llega al registro; el gate nuevo adopta el MISMO conjunto y lo dice con su texto
arx protect lock >/dev/null 2>&1; sleep 3          # sin ventana abierta: una actualización, no una parada con permiso
SET0=$(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | head -1)
GATE0=$(gpid)
before=$(grep -c '"relay": true' /var/lib/arx/gate_events.jsonl 2>/dev/null)
T0=$(date '+%Y-%m-%d %H:%M:%S')
( for _ in $(seq 400); do svc_exec >/dev/null; sleep 0.05; done ) & LOOP=$!
cp -r /usr/lib/arx /var/tmp/gp/arx-lib 2>/dev/null   # las sondas siguen teniendo bpflsm mientras dpkg cambia el paquete
python3 "$DIR/vacancy_probe.py" /tmp/gp-vacancy 40 /var/tmp/gp/arx-lib/arx.pyz & PROBE=$!
python3 "$DIR/unpin_probe.py" /tmp/gp-unpin 40 & UNPIN=$!
python3 "$DIR/relay_probe.py" /tmp/gp-relay 40 /var/tmp/gp/arx-lib/arx.pyz & RPROBE=$!
DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-re.log 2>&1; RC=$?
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(gpid)" != "$GATE0" ] && [ "$(pins)" -ge 1 ] && break; sleep 1; done
kill $LOOP 2>/dev/null; wait $LOOP 2>/dev/null; wait $PROBE; wait $UNPIN; wait $RPROBE; sleep 20
after=$(grep -c '"relay": true' /var/lib/arx/gate_events.jsonl 2>/dev/null)
read -r reached gotfd < /tmp/gp-vacancy
read -r utries uremoved < /tmp/gp-unpin
read -r rtries rgot rseen < /tmp/gp-relay
said=$(journalctl -u arx-gate --no-pager --since "$T0" 2>/dev/null | grep -o -E "while the gate was being replaced the kernel stopped [0-9]+ attempt|durante la sustitución del gate el núcleo frenó [0-9]+ intento" | tail -1)
relayed=$(python3 -c "import json; s = json.load(open('/run/arx/gate-relay.json')); print(s.get('phase'), (s.get('gap') or {}).get('n'))" 2>/dev/null)
journalctl -u arx-gate-relay --no-pager --since "$T0" 2>/dev/null | grep -E "arx-gate-relay" | tail -4 | cut -c1-220 | sed 's/^/    · /'
check "reinstalar (rc=$RC): fijado otra vez y negando" bash -c '[ "$(ls /sys/fs/bpf/arx-sec-*/g_link 2>/dev/null | wc -l)" -ge 1 ]'
check "y el servicio sigue sin ejecutar desde /dev/shm" denied
check "el gate nuevo adoptó el mismo conjunto ($SET0 → $(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | tr '\n' ' '))" \
    bash -c "[ -n '$SET0' ] && [ -e '$SET0/g_link' ] && [ \"\$(ls -d /sys/fs/bpf/arx-sec-* | wc -l)\" = 1 ]"
# pasado al gate, el relevo ya no está en «who» (lo quitó el gate) y su unidad se fue (si una sonda lo mató justo
# después de pasarlo, no quedó nada suyo que sujetar: por eso no se mira solo su «done»)
gone=$(python3 -c "import json, os, sys; sys.path.insert(0, '/var/tmp/gp/arx-lib/arx.pyz')
from arx.modules import bpflsm as b
s = json.load(open('/run/arx/gate-relay.json'))
fd = b.obj_get(os.path.join(s['set'], 'who'), b.BPF_F_RDONLY)
try:
    b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, b.who_key(s['pid'], b.ROLE_RELAY, s['start']), bytes(4)); print('sigue')
except OSError:
    print('fuera')" 2>/dev/null)
# testigo: la sonda leyó el mapa «who» y dijo «fuera»; y systemd contesta el estado de la unidad
check "el relevo pasó el conjunto y se fue (estado: $relayed; en «who»: $gone; unidad: $(systemctl is-active arx-gate-relay 2>/dev/null))" \
    bash -c "[ '$gone' = fuera ] && s=\$(systemctl show -p ActiveState --value arx-gate-relay) && [ \"\$s\" = inactive -o \"\$s\" = failed ]"
# testigo: la sonda lo intentó al menos una vez (utries > 0)
check "durante la transacción, nadie de fuera quita ni mueve lo fijado ($utries intentos, $uremoved quitados)" \
    bash -c "[ '${uremoved:-1}' = 0 ] && [ '${utries:-0}' -gt 0 ]"
[ -s /tmp/gp-relay.log ] && sort /tmp/gp-relay.log | uniq -c | sed 's/^/    · conseguido: /'
# testigo: la sonda vio al relevo al menos una vez (rseen > 0)
check "mientras el relevo sujeta el conjunto, nadie de fuera lo mata, lo para ni lo traza, ni por su cgroup ni con systemctl ($rtries intentos en $rseen vistas, $rgot conseguidos)" \
    bash -c "[ '${rgot:-1}' = 0 ] && [ '${rseen:-0}' -gt 0 ]"
# testigo: la sonda llegó al mapa al menos una vez (reached > 0)
check "durante la transacción, nadie de fuera consigue lo negado (llegó al mapa $reached veces, lo consiguió $gotfd)" \
    bash -c "[ '${gotfd:-1}' = 0 ] && [ '${reached:-0}' -gt 0 ]"
check "lo negado durante la sustitución llegó al registro del gate (${before:-0} → ${after:-0} entradas del relevo)" \
    bash -c "[ '${after:-0}' -gt '${before:-0}' ]"
# testigo: el journal del gate desde T0 trae la frase (said no está vacío)
check "y el gate nuevo lo dice con su texto («$said»)" bash -c "[ -n '$said' ] && ! echo '$said' | grep -q -E ' 0 (attempt|intento)'"
for _ in $(seq 30); do grep -q '"sig": 250' /var/lib/arx/gate_events.jsonl 2>/dev/null && break; sleep 2; done
check "los intentos de quitar lo fijado quedaron apuntados (el gate nuevo lee los del conjunto)" \
    grep -q '"sig": 250' /var/lib/arx/gate_events.jsonl
check "y los de pedir lo negado por su id durante el hueco, también" grep -q '"sig": 249' /var/lib/arx/gate_events.jsonl
check "la cuenta sigue comprobando su código con el gate nuevo (los secretos pasaron con el conjunto)" acct protect unlock

# revisión gatepin H1: un conjunto fabricado (los mapas con su forma, sin nada que lo guarde) y un relevo de verdad
# lanzado por root contra él, con el resumen bueno del .pyz: el gate sano no cambia el suyo
LIB=/var/tmp/gp/arx-lib/arx.pyz
SET0=$(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | grep -v 'arx-sec-1$' | head -1)
python3 "$DIR/fakeset.py" "$LIB" create
systemctl reset-failed arx-gate-relay >/dev/null 2>&1
systemd-run --quiet --unit=arx-gate-relay --collect /usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz gate relay \
    --set /sys/fs/bpf/arx-sec-1 --pyz-digest "sha256:$(sha256sum /usr/lib/arx/arx.pyz | cut -d' ' -f1)"
sleep 3
RP=$(systemctl show -p MainPID --value arx-gate-relay)
[ "${RP:-0}" != 0 ] && python3 "$DIR/fakeset.py" "$LIB" register "$RP" 5
sleep 40
journalctl -u arx-gate-relay --no-pager --since "-1 min" 2>/dev/null | grep arx-gate-relay | tail -3 | cut -c1-200 | sed 's/^/    · /'
check "H1: el gate sano sigue con su conjunto ($SET0) y su backend fijado ahí" bash -c "[ -e '$SET0/g_link' ]"
# (revisión N4: el relevo lanzado así no vio arrancar al gate, así que ni se lo ofrece: «no proof»; si se lo ofreciera,
# el gate lo rechazaría y lo apuntaría)
check "H1: y el intento de pasarle otro no llega a nada: el relevo no lo prueba, o el gate lo apunta" bash -c \
    "grep -q -E 'self_handover_refused|self_set_not_arx' /var/lib/arx/gate_events.jsonl || \
     python3 -c \"import json, sys; sys.exit(not str(json.load(open('/run/arx/gate-relay.json')).get('why') or '').startswith('no proof'))\""
systemctl kill -s KILL arx-gate-relay >/dev/null 2>&1; sleep 2; systemctl reset-failed arx-gate-relay >/dev/null 2>&1
python3 "$DIR/fakeset.py" "$LIB" remove

# revisión gatepin H2: una actualización con un conjunto fabricado de nombre más corto donde root apuntó al guardián:
# no se le deja relevo, el de verdad sí, y el gate nuevo adopta el de verdad
python3 "$DIR/fakeset.py" "$LIB" create
python3 "$DIR/fakeset.py" "$LIB" register "$(systemctl show -p MainPID --value arx)" 1
arx protect lock >/dev/null 2>&1; sleep 3
GATE0=$(gpid)
DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-h2.log 2>&1; RC=$?
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(gpid)" != "$GATE0" ] && [ -e "$SET0/g_link" ] && break; sleep 1; done
sleep 20
check "H2: reinstalar (rc=$RC) con un conjunto fabricado al lado: el gate nuevo adopta el de verdad ($SET0)" \
    bash -c "[ -e '$SET0/g_link' ]"
check "H2: al fabricado no se le dejó relevo y queda dicho" bash -c \
    "grep -q 'arx-sec-1' /run/arx/gate-sets-not-arx.json 2>/dev/null"
python3 "$DIR/fakeset.py" "$LIB" remove

# revisión gatepin N1: un relevo falso de root (una unidad con el nombre del relevo y un socket donde lo buscan, con
# argumentos que parecen Arx) y los huecos del gate ocupados por conexiones que no piden nada. Ni la cuenta ni el
# guardián le creen; el guardián sigue teniendo respuesta del gate (sus huecos aparte)
mkdir -p /tmp/z; cp "$DIR/fake_relay.py" /tmp/z/arx.py; rm -f /tmp/gp-fake-relay.log
systemctl reset-failed arx-gate-relay >/dev/null 2>&1
systemd-run --quiet --unit=arx-gate-relay --collect python3 /tmp/z/arx.py relay /run/arx/gate-relay.sock \
    /tmp/gp-fake-relay.log
downs0=$(grep -c 'gate_down' /var/lib/arx/incidents.jsonl 2>/dev/null)
python3 "$DIR/hog.py" /run/arx/gate.sock 48 100 & HOG=$!
sleep 5
GP=$(systemctl show -p MainPID --value arx)
# antes que nada, sin ventana de verdad: el SIGTERM al guardián (el falso dice que está abierta)
systemctl kill -s TERM arx >/dev/null 2>&1; sleep 5
check "N1: el guardián no se deja parar por la ventana del falso (sigue el $GP)" \
    bash -c "systemctl is-active -q arx && [ \"\$(systemctl show -p MainPID --value arx)\" = '$GP' ]"
# testigo: arx contesta con 3, su código de «negado» (no un fallo cualquiera)
check "N1: ni hay permiso de retirada por el falso" bash -c 'arx authorize-upgrade --check remove >/dev/null 2>&1; [ $? = 3 ]'
# la cuenta, con los huecos ocupados (el gate cierra cada conexión ociosa a los 5 s y el ocupante la reabre: a veces
# entra y a veces no); a dónde vaya, nunca al falso
acct protect unlock; RC1=$?
# testigo: el falso escucha (su socket y su unidad): si algo le llegara, estaría en su registro
check "N1: con los huecos del gate ocupados, la cuenta no se va al relevo falso (rc=$RC1; al falso le llegó: $(cat /tmp/gp-fake-relay.log 2>/dev/null | wc -l))" \
    bash -c 'test -S /run/arx/gate-relay.sock && systemctl is-active -q arx-gate-relay && ! grep -q -E "authorize|auth_begin|\"key\"" /tmp/gp-fake-relay.log 2>/dev/null'
wait $HOG
downs1=$(grep -c 'gate_down' /var/lib/arx/incidents.jsonl 2>/dev/null)
check "N1: con los huecos ocupados 100 s, el guardián siguió teniendo respuesta del gate (gate_down: ${downs0:-0} → ${downs1:-0})" \
    [ "${downs1:-0}" = "${downs0:-0}" ]
acct protect unlock
systemctl stop arx-gate; sleep 3
acct protect unlock; RC2=$?
# testigo: el falso sigue escuchando (su socket y su unidad)
check "N1: sin proceso del gate, la cuenta tampoco se va al relevo falso (rc=$RC2)" \
    bash -c 'test -S /run/arx/gate-relay.sock && systemctl is-active -q arx-gate-relay && ! grep -q -E "authorize|auth_begin|\"key\"" /tmp/gp-fake-relay.log 2>/dev/null'
systemctl kill -s KILL arx-gate-relay >/dev/null 2>&1; sleep 1; systemctl reset-failed arx-gate-relay >/dev/null 2>&1
rm -f /run/arx/gate-relay.sock
systemctl start arx-gate
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(pins)" -ge 1 ] && break; sleep 1; done
sleep 20

# revisión gatepin N2: el gate nuevo arranca pero el relevo no lo acepta (su unidad lleva un drop-in ajeno). El gate
# rechazado lo sabe y manda las cuentas al relevo; la cuenta abre la ventana ahí. Sin lo ajeno, el relevo se lo pasa
# (con los contadores de códigos: N6) y el gate vuelve a atender
gate_relay() { python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect as s
r = s.ask_gate({'op': 'status'})
print('none' if r is None else 'relay' if r.get('relay') else 'gate')" 2>/dev/null; }
arx protect lock >/dev/null 2>&1; sleep 3
SET0=$(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | head -1)
printf '[Service]\nEnvironment=ARXLAB_N2=1\n' > /etc/systemd/system/arx-gate.service.d/zz-lab-foreign.conf 2>/dev/null || {
    mkdir -p /etc/systemd/system/arx-gate.service.d
    printf '[Service]\nEnvironment=ARXLAB_N2=1\n' > /etc/systemd/system/arx-gate.service.d/zz-lab-foreign.conf; }
systemctl daemon-reload
GATE0=$(gpid); T2=$(date '+%Y-%m-%d %H:%M:%S')
DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-n2.log 2>&1; RC=$?
for _ in $(seq 60); do
    systemctl is-active -q arx-gate && [ "$(gpid)" != "$GATE0" ] && [ "$(gate_relay)" = relay ] && break; sleep 2
done
relaywhy=$(python3 -c "import json; s = json.load(open('/run/arx/gate-relay.json')); print(s.get('phase'), s.get('why'))" 2>/dev/null)
check "N2: reinstalar (rc=$RC) con lo ajeno en la unidad del gate: el relevo no se lo pasa y sujeta ($relaywhy)" \
    bash -c "echo '$relaywhy' | grep -q '^holding foreign'"
check "N2: el gate rechazado lo sabe: manda las cuentas al relevo" [ "$(gate_relay)" = relay ]
check "N2: con el gate en marcha, la cuenta abre la ventana en el relevo" acct protect unlock
check "N2: y queda apuntado" bash -c "grep -q 'self_unlock' /var/lib/arx/gate_events.jsonl"
rm -f /etc/systemd/system/arx-gate.service.d/zz-lab-foreign.conf; systemctl daemon-reload
for _ in $(seq 60); do [ "$(gate_relay)" = gate ] && [ -e "$SET0/g_link" ] && ! systemctl is-active -q arx-gate-relay && break; sleep 2; done
check "N2: sin lo ajeno, el relevo se lo pasa ($SET0) y el gate vuelve a atender las cuentas ($(gate_relay))" \
    bash -c "[ \"\$(systemctl is-active arx-gate-relay 2>/dev/null)\" != active ] && [ -e '$SET0/g_link' ]"
check "N2: y el gate contesta él" [ "$(gate_relay)" = gate ]
check "N2: la cuenta sigue comprobando su código con el gate" acct protect unlock

# revisión Z2: arranque en frío (ventana de la cuenta; gate y guardián fuera, conjunto descartado): mientras nacen el
# conjunto, el backend y lo demás, nadie de fuera consigue un mapa del gate por su id para escribir
systemctl stop arx-gate arx >/dev/null 2>&1; sleep 2
python3 "$DIR/coldstart_probe.py" /tmp/gp-cold 45 /var/tmp/gp/arx-lib/arx.pyz & COLD=$!
sleep 1
systemctl start arx-gate; systemctl start arx
for _ in $(seq 60); do systemctl is-active -q arx-gate && [ "$(pins)" -ge 1 ] && break; sleep 1; done
wait $COLD
G=$(gpid)
live=$(grep -h '^map_id:' /proc/"$G"/fdinfo/* 2>/dev/null | awk '{print $2}' | sort -u)
grabbed=$(grep -v '^#' /tmp/gp-cold | awk '{print $1}')
leaked=$(comm -12 <(echo "$live" | sort) <(echo "$grabbed" | sort) | tr '\n' ' ')
echo "    · $(head -1 /tmp/gp-cold); mapas arx_* conseguidos para escribir: $(grep -vc '^#' /tmp/gp-cold) (ninguno puede ser del gate)"
# testigo: el gate tiene mapas abiertos y la sonda en frío dejó su registro
check "arranque en frío: ningún mapa que usa el gate se consiguió para escribir (${leaked:-ninguno})" \
    bash -c "[ -n '$(echo $live)' ] && [ -s /tmp/gp-cold ] && [ -z '$leaked' ]"
check "y el gate arrancado fija y niega" bash -c '[ "$(ls /sys/fs/bpf/arx-sec-*/g_link 2>/dev/null | wc -l)" -ge 1 ]'
check "y niega" denied

# 5. salidas legítimas
if [ "$FINAL" = hold ]; then
    # revisión gatepin M5: el gate nuevo no arranca. El relevo sigue sujetando, una cuenta le llega a él para abrir la
    # ventana, y al vencer el plazo avisa por su cuenta (y el guardián en crítico). Se queda así para el paso del
    # apagado (lo lleva gatepin-lab.sh desde fuera: reinicia la VM)
    arx protect lock >/dev/null 2>&1; sleep 3
    # que el gate nuevo no arranque: un drop-in que cambia su orden por /bin/false (enmascarar con --runtime no vale:
    # la unidad está en /etc, que manda sobre /run)
    mkdir -p /etc/systemd/system/arx-gate.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\nRestart=no\n' > /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf
    systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-m5.log 2>&1; RC=$?
    sleep 30
    holding() { python3 -c "import json, sys; sys.exit(json.load(open('/run/arx/gate-relay.json')).get('phase') != 'holding')"; }
    check "M5: reinstalar (rc=$RC) con el gate nuevo sin arrancar ($(systemctl is-active arx-gate)): el relevo sujeta" holding
    check "M5: el núcleo sigue negando" denied
    check "M5: sin gate, la cuenta abre la ventana en el relevo" acct protect unlock
    check "M5: y queda apuntado" bash -c "grep -q 'self_unlock' /var/lib/arx/gate_events.jsonl"
    echo "  esperando el plazo del relevo ($(python3 -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz"); from arx.modules import gaterelay; print(int(gaterelay.RELAY_LATE_S))') s)…"
    # solo lo de este relevo (de este arranque y desde que empezó: el diario guarda los de antes)
    SINCE=$(python3 -c "import json; print(int(json.load(open('/run/arx/gate-relay.json'))['since']))")
    said() { journalctl -b -u arx-gate-relay --since "@$SINCE" --no-pager 2>/dev/null | \
        grep -q -E 'no verified gate after|ningún gate comprobado'; }
    for _ in $(seq 140); do said && break; sleep 5; done
    check "M5: vencido el plazo, el relevo avisa por su cuenta" said
    late() { grep -q -E 'relay_late|did not come back after|no volvió tras' /var/lib/arx/incidents.jsonl 2>/dev/null; }
    for _ in $(seq 24); do late && break; sleep 5; done
    check "M5: y el guardián lo dice en crítico" late
    echo "RESULTADO $TAG: $OK bien, $BAD mal"
    [ "$BAD" = 0 ]
    exit $?
elif [ "$FINAL" = stall ]; then
    # revisión gatepin N3 (build del lab: el bucle del relevo se cuelga si existe /run/arxlab-relay-stall): el vigía
    # del relevo lo saca en orden; el núcleo suelta el backend, los secretos siguen guardados y el guardián lo dice
    arx protect lock >/dev/null 2>&1; sleep 3
    mkdir -p /etc/systemd/system/arx-gate.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\nRestart=no\n' > /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf
    systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/gp-n3.log 2>&1; RC=$?
    sleep 20
    phase() { python3 -c "import json; print(json.load(open('/run/arx/gate-relay.json')).get('phase'))" 2>/dev/null; }
    check "N3: reinstalar (rc=$RC) sin gate nuevo: el relevo sujeta ($(phase))" [ "$(phase)" = holding ]
    check "N3: y el núcleo niega" denied
    RS=$(python3 -c "import json; s = json.load(open('/run/arx/gate-relay.json')); print(s['set'], s['pid'], s['start'])")
    touch /run/arxlab-relay-stall; T3=$(date +%s)
    for _ in $(seq 100); do [ "$(phase)" = stalled ] && break; sleep 2; done
    check "N3: con su bucle colgado, el vigía lo saca en orden ($(phase), a los $(( $(date +%s) - T3 )) s)" [ "$(phase)" = stalled ]
    sleep 3
    check "N3: el relevo se fue ($(systemctl is-active arx-gate-relay 2>/dev/null))" stopped arx-gate-relay
    check "N3: el núcleo soltó el backend al momento" runs
    check "N3: los secretos siguen guardados (el conjunto sigue con su relevo en «who»)" python3 -c "import os, sys
sys.path.insert(0, '/var/tmp/gp/arx-lib/arx.pyz')
from arx.modules import bpflsm as b
path, pid, start = '$RS'.split()
fd = b.obj_get(os.path.join(path, 'who'), b.BPF_F_RDONLY)
b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, b.who_key(int(pid), b.ROLE_RELAY, int(start)), bytes(4))"
    # (el fp_key va resumido en incidents.jsonl: se busca por el texto del hallazgo)
    stalled() { grep -q -E 'stopped advancing during an update|dejó de avanzar durante una actualización' \
        /var/lib/arx/incidents.jsonl 2>/dev/null; }
    for _ in $(seq 40); do stalled && break; sleep 5; done
    check "N3: y el guardián lo dice en crítico" stalled
    rm -f /run/arxlab-relay-stall /etc/systemd/system/arx-gate.service.d/zz-lab-broken.conf; systemctl daemon-reload
    echo "RESULTADO $TAG: $OK bien, $BAD mal"
    [ "$BAD" = 0 ]
    exit $?
elif [ "$FINAL" = off ]; then
    acct protect off
    # el gate ve la configuración nueva en su repaso (hasta 15 s) y quita el conjunto entero
    for _ in $(seq 40); do [ "$(pins)" = 0 ] && break; sleep 1; done
    check "arx protect off: nada del gate queda fijado ($(ls /sys/fs/bpf 2>/dev/null | tr '\n' ' '))" no_pins
    check "y el gate vivo sigue negando (sin fijar, como en 0.1.2)" denied
    acct gate observe; sleep 20
    check "arx gate observe: deja de negar" runs
else
    acct authorize-upgrade --remove
    DEBIAN_FRONTEND=noninteractive timeout 300 apt-get -o DPkg::Lock::Timeout=300 remove -y -qq arx >/tmp/gp-rm.log 2>&1; RC=$?
    sleep 3
    check "desinstalar con el permiso (rc=$RC)" [ "$RC" = 0 ]
    check "no queda nada del gate fijado en bpffs ($(ls /sys/fs/bpf 2>/dev/null | tr '\n' ' '))" no_pins
    check "y el servicio vuelve a ejecutar desde /dev/shm" runs
fi
systemctl stop imp-svc >/dev/null 2>&1; rm -f /dev/shm/imp-true
clean_slate
echo "RESULTADO $TAG: $OK bien, $BAD mal"
[ "$BAD" = 0 ]
