#!/usr/bin/env bash
# Autoprotección en un host de verdad (no en un contenedor: ahí el núcleo conoce al gate por otro número y no guarda lo
# mismo). Instala el .deb de este árbol, activa la autoprotección, reinicia el gate y comprueba que los secretos de los
# códigos siguen guardados en el núcleo, que Arx no se niega nada a sí mismo y que el registro queda sellado.
#   sudo CI=1 bash lab/protect-host-lab.sh          (o ARX_LAB_HOST=yes)
# Deja el host sin Arx: solo en uno de usar y tirar, y nunca donde Arx ya está instalado.
set -uo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || exec sudo CI="${CI:-}" ARX_LAB_HOST="${ARX_LAB_HOST:-}" bash "$0" "$@"
if [ -z "${CI:-}" ] && [ "${ARX_LAB_HOST:-}" != yes ]; then
    echo "instala y quita Arx en ESTE host: solo con CI=1 o ARX_LAB_HOST=yes" >&2; exit 2
fi
if [ -e /etc/arx ] || [ -e /var/lib/arx ] || dpkg -s arx >/dev/null 2>&1; then
    echo "aquí ya hay un Arx: este laboratorio no lo toca" >&2; exit 2
fi
PASS=0; FAIL=0; LAB_T0=$(date +%s)
step() { printf '\n══ %s ══\n' "$*"; }
pass() { echo "  [OK] $*"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); gate_facts; }
# con cada fallo, cómo está el gate y lo último que dijo: si arrancó otra vez, cuándo y por qué
gate_facts() {
    systemctl show arx-gate -p ActiveState,SubState,MainPID,NRestarts,Result,ExecMainStatus,ActiveEnterTimestamp 2>/dev/null | paste -sd' ' | cut -c1-400
    timeout 10 journalctl -u arx-gate --since "@$LAB_T0" -n 25 --no-pager -o short-precise 2>/dev/null | cut -c1-260
}
check() { local n=$1; shift; if "$@"; then pass "$n"; else fail "$n"; return 1; fi; }
wait_for() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 1; done; return 1; }
apy() { python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
$1" "${@:2}"; }

export ARX_LAB_ACCT=labadmin; ARX_LAB_KEY="lab $(head -c 18 /dev/urandom | base64 | tr -d '/+')"; export ARX_LAB_KEY
WORK=$(mktemp -d); rm -f /var/tmp/arxlab-lastwin "/root/lab-totp-$ARX_LAB_ACCT"
acct() { bash lab/gatepin/acct.sh "$@"; }
TR=/sys/kernel/tracing/instances/arxlab
cleanup() {
    [ -e /etc/systemd/system/arx.service.d/50-arx-protect.conf ] && acct protect off >/dev/null 2>&1
    systemctl disable --now arx arx-gate arx-dnsearly >/dev/null 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    # un gate que no se paró retiene lo que el host ejecuta y ya no hay quien lo pare: no se deja ninguno detrás
    if left_running; then echo "quedaban procesos de Arx al quitarlo:"; ps -o pid,ppid,stat,etimes,args -p "$(arx_pids | paste -sd,)" | cut -c1-160
        echo 1 > /sys/fs/cgroup/arx.slice/cgroup.kill; sleep 1; left_running && echo "y ahí siguen: $(arx_pids | xargs)"; fi
    rm -rf /etc/arx /var/lib/arx /run/arx "$WORK"
    # con el gate parado y sin permiso, el paquete no se deja quitar; ya sin su configuración, sí
    ! dpkg -s arx >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -f /var/tmp/arxlab-lastwin "/root/lab-totp-$ARX_LAB_ACCT"
    nft delete table inet arx 2>/dev/null; systemctl daemon-reload
    [ ! -d "$TR" ] || { auditctl -D -k arxlab >/dev/null 2>&1; for d in "$TR"/events/syscalls/sys_exit_*/enable; do
        [ "$(cat "$d")" = 0 ] || echo 0 > "$d"; done
        for d in arxl_rename arxl_unlink; do
            [ ! -d "$TR/events/kprobes/$d" ] || echo 0 > "$TR/events/kprobes/$d/enable"; done
        rmdir "$TR"
        for d in arxl_rename arxl_unlink; do
            [ ! -d "/sys/kernel/tracing/events/kprobes/$d" ] || echo "-:kprobes/$d" >> /sys/kernel/tracing/kprobe_events; done; }
}
arx_pids() { cat /sys/fs/cgroup/arx.slice/cgroup.procs /sys/fs/cgroup/arx.slice/*/cgroup.procs 2>/dev/null; }
left_running() { [ -n "$(arx_pids)" ]; }
trap cleanup EXIT

step "el paquete de este árbol, instalado y con la autoprotección"
# testigo: sin el LSM bpf no hay nada que comprobar, y se dice como fallo
check "el núcleo tiene el LSM bpf" grep -qw bpf /sys/kernel/security/lsm
dpkg -s nftables auditd >/dev/null 2>&1 || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive \
    apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables auditd; } >/dev/null 2>&1
packaging/build-deb.sh >/dev/null 2>&1
check "arx instalado" env DEBIAN_FRONTEND=noninteractive dpkg -i ./dist/arx_all.deb >"$WORK/dpkg" 2>&1
(umask 077; cat > "$WORK/answers.json" <<J
{"lang": "en", "admin_name": "$ARX_LAB_ACCT", "admin_key": "$ARX_LAB_KEY", "require_key": false, "baseline_days": 1,
 "tier": "core", "min_sev": "high", "ip_response": "block"}
J
)
check "arx setup desatendido" bash -c "arx setup --answers '$WORK/answers.json' >/dev/null 2>&1"
rm -f "$WORK/answers.json"
{ arx recon; arx learn; arx learn; arx learn --seal; arx canaries plant; } >/dev/null 2>&1
check "arx service install --enforce" bash -c "arx service install --enforce >'$WORK/svc' 2>&1"
check "arx gate on" bash -c "bash lab/gatepin/acct.sh gate on >'$WORK/gate' 2>&1"
answers() { apy "from arx.modules import selfprotect as s
sys.exit(0 if s.ask_gate({'op': 'status'}) else 1)"; }
check "el gate contesta" wait_for 30 answers

# lo que el núcleo niega a un hilo de Arx, con la operación, el fichero y la hora: si algo de lo que sigue falla, se enseña
names() {   # nombre, argumentos y las funciones del núcleo que los reciben (la primera que haya)
    local ev=$1 args=$2 f; shift 2
    for f; do
        grep -q " $f\$" /proc/kallsyms || continue
        echo "p:kprobes/$ev $f $args" >> /sys/kernel/tracing/kprobe_events || continue
        echo 'comm ~ "arx*" || comm ~ "python3*"' > "$TR/events/kprobes/$ev/filter"
        echo 1 > "$TR/events/kprobes/$ev/enable"
        return 0
    done
    echo "names: $ev no"
}
trace_on() {
    local c d
    mkdir "$TR" || return 1
    echo mono > "$TR/trace_clock"
    for c in unlink unlinkat rmdir rename renameat renameat2 truncate ftruncate link linkat open openat openat2 chmod fchmod fchmodat; do
        d="$TR/events/syscalls/sys_exit_$c"
        [ -d "$d" ] && echo 'ret == -1' > "$d/filter" && echo 1 > "$d/enable"
    done
    # y con qué ficheros: lo que el núcleo recibe en cada cambio de nombre y cada borrado de Arx (`names`)
    names arxl_rename 'from=+0(+0($arg2)):string to=+0(+0($arg4)):string' do_renameat2 filename_renameat2
    names arxl_unlink 'name=+0(+0($arg2)):string' do_unlinkat filename_unlinkat
    auditctl -a always,exit -F arch=b64 -S unlink,unlinkat,rmdir,rename,renameat,renameat2,truncate,ftruncate,link,linkat,open,openat \
        -F exit=-EPERM -k arxlab
}
trace_show() {
    python3 -c 'import time; print("      reloj: mono %.3f = %s" % (time.monotonic(), time.strftime("%T")))'
    # los de Arx por su nombre y por su proceso: los hilos sin nombre propio salen como «python3»
    local pids
    pids=$(pgrep -d '|' -f 'arx (run|gate|protect|relay)|/usr/bin/arx')
    # (los de un gate que ya no está, también). De cada negativa, lo que el mismo hilo pidió justo antes
    grep -v '^#' "$TR/trace" | grep -iE "arx|python3-|-(${pids:-0}) " | awk '
        { t = $0; sub(/ +\[.*/, "", t) }
        / arxl_/ { last[t] = $0; next }
        { if (t in last) { print last[t]; delete last[t] } print }' | cut -c1-300 | tail -80
    ausearch -k arxlab -i 2>/dev/null | grep -E 'type=(SYSCALL|PATH)' | grep -v 'type=CONFIG' | cut -c1-330 | tail -60
    apy "import json, time
from arx import config
for line in (config.state_dir() / 'gate_events.jsonl').read_text(errors='replace').splitlines():
    e = json.loads(line)
    if float(e.get('at') or 0) >= float(sys.argv[1]) - 30:
        print('     ', time.strftime('%T', time.localtime(float(e['at']))), str({k: v for k, v in e.items() if k != 'at'})[:260])" "$T0" | tail -60
    journalctl -u arx -u arx-gate --since "@$((T0 - 30))" --no-pager -o short-precise | cut -c1-230 | tail -120
}
trace_on >"$WORK/trace" 2>&1 || cat "$WORK/trace"
T0=$(date +%s); T_ON=$T0
check "arx protect on" bash -c "arx protect on >'$WORK/protect' 2>&1" || trace_show
[ "$FAIL" = 0 ] || tail -n 5 "$WORK"/{dpkg,svc,gate,protect} 2>/dev/null

guarded() { apy "from arx.modules import selfprotect as s
r = s.ask_gate({'op': 'status'}) or {}
sys.exit(0 if r.get('secrets') == 'kernel' and r.get('secrets_pinned') else 1)"; }
pinned() { [ -n "$(find /sys/fs/bpf -maxdepth 1 -name 'arx-sec-[0-9]*' -print -quit)" ]; }
check "los secretos de los códigos están guardados en el núcleo y fijados" wait_for 60 guarded

step "un reinicio del gate"
G0=$(systemctl show -p MainPID --value arx-gate)
systemctl restart arx-gate 2>/dev/null
# testigo: abajo, con la cuenta, el gate sí cambia de proceso
check "con la autoprotección puesta, systemctl restart arx-gate se niega" \
    test "$(systemctl show -p MainPID --value arx-gate)" = "$G0"
acct protect off >"$WORK/off" 2>&1 && pass "arx protect off con la cuenta" || { fail "arx protect off con la cuenta"; tail -n 5 "$WORK/off"; }
T0=$(date +%s)
systemctl restart arx-gate; RC=$?; T1=$(date +%s)
check "y puesta otra vez" bash -c "arx protect on >'$WORK/protect' 2>&1" || {
    echo "      reinicio del gate: código $RC, $((T1 - T0)) s; arx protect on: $(($(date +%s) - T1)) s"
    tail -n 12 "$WORK/protect"; systemctl --no-pager -n 0 status arx-gate arx | head -30
    trace_show; }
renewed() { local p; p=$(systemctl show -p MainPID --value arx-gate); [ "$p" != 0 ] && [ "$p" != "$G0" ]; }
check "el gate es otro proceso" wait_for 30 renewed
check "siguen guardados y fijados" wait_for 60 guarded
check "el conjunto está fijado con el prefijo arx-sec-" pinned
guarded && pinned || { ls /sys/fs/bpf /sys/fs/bpf/arx* 2>&1; arx protect 2>&1 | head -20; journalctl -u arx-gate --since "@$T0" -o cat | tail -20; }

# testigo de lo que sigue: a otro sí se le niega, y queda apuntado
GUARD=$(systemctl show -p MainPID --value arx)
bash -c 'echo $$ > "$1"; kill -9 "$2"' _ "$WORK/killer" "$GUARD" 2>/dev/null
KILLER=$(cat "$WORK/killer")
denials() {   # denials witness|rest: las negativas desde que se enciende, la del testigo o las demás
    apy "import json
from arx import config
killer, t0, want = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
got = []
for line in (config.state_dir() / 'gate_events.jsonl').read_text(errors='replace').splitlines():
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get('action') == 'self_denied' and float(e.get('at') or 0) >= t0:
        got.append(e)
for e in got:
    # systemd (pid 1) reaplica los topes de las unidades en cada daemon-reload y se le niega: no es Arx
    if e.get('sender') == killer if want == 'witness' else e.get('sender') not in (killer, 1):
        print({k: e.get(k) for k in ('sender', 'comm', 'exe', 'sig', 'n', 'file')})" "$KILLER" "$T_ON" "$1"
}
seen() { denials witness | grep -q .; }
check "matar al guardián se niega y queda apuntado" wait_for 90 seen
check "y el guardián es el mismo" test "$(systemctl show -p MainPID --value arx)" = "$GUARD"
sleep 45   # un barrido entero del guardián con el gate nuevo
REST=$(denials rest) || REST="no se pudo leer"
# testigo: la negativa de arriba se leyó del mismo registro con la misma función
if [ -z "$REST" ]; then pass "ninguna otra negativa: a Arx no se le niega nada"; else
    fail "ninguna otra negativa: a Arx no se le niega nada"; echo "      guardián $GUARD"; head -10 <<<"$REST"; trace_show; fi

step "un servicio con su propio /sys, y el bpffs del servidor"
# systemd da a un servicio con PrivateNetwork=yes un /sys nuevo y quita antes el heredado, con su copia del bpffs (desde
# systemd 257); unshare hace lo mismo con esa copia en cualquier systemd
T2=$(date +%s)
unmounts() {   # unmounts PID|others: las negativas de desmontar desde T2, las de ese proceso o las de los demás
    apy "import json
from arx import config
from arx.modules import bpflsm
who, t2 = sys.argv[1], float(sys.argv[2])
one = int(sys.argv[3])
for line in (config.state_dir() / 'gate_events.jsonl').read_text(errors='replace').splitlines():
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get('action') == 'self_denied' and e.get('sig') == bpflsm.PIN_MARK and float(e.get('at') or 0) >= t2 and \
            (e.get('sender') == one) == (who == 'one'):
        print({k: e.get(k) for k in ('sender', 'comm', 'exe', 'sig', 'n')})" "$1" "$T2" "$(cat "$WORK/unmounter")"
}
set_there() { guarded && pinned; }
check "con el conjunto puesto" set_there
B=$(date +%s%N)
check "arranca un servicio con PrivateNetwork=yes" systemd-run --quiet --wait -p PrivateNetwork=yes true
echo "      $(systemctl --version | head -1): $((($(date +%s%N) - B) / 1000000)) ms"
own_copy() { unshare -m --propagation slave sh -c 'umount /sys/fs/bpf && ! grep -q " /sys/fs/bpf " /proc/self/mountinfo'; }
check "un proceso quita su copia del bpffs en su espacio de montajes" own_copy
check "y el conjunto sigue fijado" pinned
# testigo: el del servidor no se quita, y queda apuntado; lo que se hubiera negado antes ya se habría leído con esto
bash -c 'echo $$ > "$1"; exec umount /sys/fs/bpf' _ "$WORK/unmounter" 2>/dev/null; RC=$?
check "quitar el del servidor se niega" test "$RC" != 0
check "y sigue montado, con el conjunto" pinned
noted() { unmounts one | grep -q .; }
check "queda apuntado" wait_for 90 noted
REST=$(unmounts others) || REST="no se pudo leer"
# testigo: la negativa del servidor, arriba, se leyó del mismo registro con la misma función
if [ -z "$REST" ]; then pass "de las copias no se apunta ninguna negativa"; else
    fail "de las copias no se apunta ninguna negativa"; head -5 <<<"$REST"; fi

step "lo que dice arx doctor, y el registro"
OWN=$(apy "import json
from arx import config
n = 0
for line in (config.state_dir() / 'incidents.jsonl').read_text(errors='replace').splitlines():
    try:
        e = json.loads(line)
    except ValueError:
        continue
    n += 1
    kind, said = e.get('finding_kind') or e.get('kind'), str(e.get('detail') or '')
    if e.get('sev') in ('high', 'crit') and (kind == 'canary' or 'different Arx accounts' in said or 'own list' in said):
        print(e.get('at'), e.get('sev'), kind, said[:200])
if not n:
    print('el registro no tiene ninguna línea')") || OWN="no se pudo leer"
# apagar y encender con la cuenta, un reinicio del gate y lo que lee el propio Arx no son avisos graves
# testigo: un registro sin líneas no pasa
if [ -z "$OWN" ]; then pass "ningún aviso grave por lo que hace el propio Arx"; else
    fail "ningún aviso grave por lo que hace el propio Arx"; head -8 <<<"$OWN"; fi
arx doctor --json > "$WORK/doctor.json" 2>/dev/null
doctor_ok() { python3 - "$WORK/doctor.json" "$1" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
c = next((x for x in d["checks"] if x["id"] == sys.argv[2]), None)
if c is None or c["status"] != "ok":
    print("     ", c)
    sys.exit(1)
P
}
check "arx doctor: gate_secrets bien" doctor_ok gate_secrets
check "arx doctor: self bien" doctor_ok self
check "el guardián aprende de al menos un servicio de los que corren" wait_for 180 python3 lab/systemd/learning.py services
# testigo: lo que aprende sale de ese mismo árbol, y arx doctor contestó con sus comprobaciones
check "ni arx doctor ni el registro dicen que no se puede leer el árbol de cgroups" python3 lab/systemd/learning.py tree
sealed() { python3 lab/systemd/sealed.py "$T0" >"$WORK/sealed" 2>&1; }   # la de una orden la ata el guardián cada minuto
check "las líneas nuevas del registro quedan selladas" wait_for 150 sealed
cat "$WORK/sealed"
arx log verify > "$WORK/verify" 2>&1; RC=$?
if [ "$RC" = 0 ]; then pass "arx log verify"; else fail "arx log verify (código $RC)"; tail -n 8 "$WORK/verify"; fi

step "resultado"
check "se quita con la cuenta" bash -c "bash lab/gatepin/acct.sh protect off >'$WORK/off' 2>&1" || true
[ -e /etc/systemd/system/arx.service.d/50-arx-protect.conf ] && tail -n 5 "$WORK/off"
echo "$PASS pasan · $FAIL fallan"
[ "$FAIL" = 0 ]
