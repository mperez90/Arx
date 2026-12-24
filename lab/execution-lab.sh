#!/usr/bin/env bash
# Lab de ejecución maliciosa (W3) con el servicio real en una VM Lima, en --enforce. Cada caso lo lanza un SERVICIO
# (un servicio comprometido: el modelo de amenaza de Arx), nunca una sesión:
#   1. un programa que corre solo desde memoria (memfd_create + execve): crítico, suspendido;
#   2. un programa que borra su propio ejecutable al arrancar: alto, suspendido;
#   3. un servicio que se engancha con ptrace a otro proceso (auditd): alto, suspendido el que se engancha;
#   4. un minero por su nombre (xmrig) y otro por su línea de órdenes (stratum+tcp, --donate-level): críticos,
#      suspendidos; un proceso con CPU alta y sin nada de minero NO se suspende;
#   5. un servicio que ejecuta un script desde /var/tmp con bash (el rodeo del gate): alto, congelado, con copia del
#      script; el mismo script lanzado desde una sesión (un administrador) no avisa;
#   6. todo se deshace con `arx undo`.
#
#   bash lab/execution-lab.sh        ARX_LIMA_VM=arx-deb13 bash lab/execution-lab.sh     ARX_LIMA_VM=arx-rocky9 …
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VM:-arx-victim}
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
vm() { limactl shell "$VM" sudo bash -c "$1"; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
undo_py() {   # undo_py PATRÓN → deshace (la API de `arx undo`, como root) lo que casa en id, detalle, ruta o tipo
    echo "import sys, re; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); from arx.modules import response
for u in response.undoable():
    if re.search(r'$1', ' '.join(str(u.get(k) or '') for k in ('id', 'detail', 'ip', 'user', 'kind'))):
        print(response.undo(u['id']))"
}
UNITS="arxlab-memfd arxlab-deleted arxlab-tracer arxlab-tracee arxlab-xmrig arxlab-pool arxlab-busy arxlab-tmpscript arxlab-piped"

cleanup() {
    vm "for u in $UNITS; do systemctl kill -s CONT \$u 2>/dev/null; systemctl stop \$u 2>/dev/null; done
        python3 -c \"$(undo_py "arxlab")\" >/dev/null 2>&1
        rm -rf /var/lib/arxlab-exec /usr/local/bin/xmrig /var/tmp/arxlab-loop.sh; pkill -f arxlab-loop.sh; true" >/dev/null 2>&1
}
trap cleanup EXIT

# ¿hay un incidente nuevo de este tipo y gravedad que nombre esto? (solo las líneas desde N)
incident() {   # incident N KIND SEV PATRÓN
    vm "tail -n +$(($1 + 1)) /var/lib/arx/incidents.jsonl | grep '\"finding_kind\": \"$2\"' | grep '\"sev\": \"$3\"' \
        | grep -q '$4'"
}
# ¿está suspendido (SIGSTOP: estado T) el proceso principal de la unidad, o congelado su cgroup?
stopped() {   # stopped UNIDAD
    vm "pid=\$(systemctl show -p MainPID --value $1); [ \"\$pid\" -gt 0 ] && \
        { grep -q '^State:.*[Tt] ' /proc/\$pid/status || grep -qx 1 /sys/fs/cgroup/system.slice/$1.service/cgroup.freeze 2>/dev/null \
          || grep -q 'frozen 1' /sys/fs/cgroup/system.slice/$1.service/cgroup.events 2>/dev/null; }"
}
not_stopped() { ! stopped "$1"; }
tracer_only() { stopped arxlab-tracer && ! stopped arxlab-tracee; }
pool_only() { stopped arxlab-pool && ! stopped arxlab-busy; }
qcount() { vm "ls /var/lib/arx/vault 2>/dev/null | grep -c ^q-"; }
has_technique() {   # has_technique N PATRÓN TÉCNICA → ¿algún incidente nuevo que case lleva esa técnica en arx.event/1?
    vm "python3 - <<'PY'
import json, sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.export import schema
for i, l in enumerate(open('/var/lib/arx/incidents.jsonl', errors='replace')):
    if i >= $1 and '$2' in l:
        ev = schema.event_of(json.loads(l)) or {}
        if '$3' in [m.get('id') for m in ev.get('mitre') or []]:
            sys.exit(0)
sys.exit(1)
PY"
}
latency() {   # latency T0 KIND PATRÓN → segundos desde T0 hasta el incidente
    vm "python3 - <<'PY'
import json, datetime
rows = [json.loads(l) for l in open('/var/lib/arx/incidents.jsonl') if '\"$2\"' in l and '$3' in l]
print(round(datetime.datetime.fromisoformat(rows[-1]['at']).timestamp() - $1, 1) if rows else -1)
PY"
}

step "1. Arx de este árbol en $VM, en --enforce, con auditd"
vm "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc"
git archive HEAD src packaging | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
if vm "command -v dpkg >/dev/null"; then
    check "paquete construido e instalado" vm "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install \
        -y -qq auditd >/dev/null 2>&1; cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
        DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1 && systemctl is-active -q arx"
else
    check "paquete construido e instalado" vm "dnf -y -q install audit rpm-build >/dev/null 2>&1; cd /tmp/arxsrc && \
        packaging/build-rpm.sh >/dev/null 2>&1 && rpm -Uvh --force dist/arx.noarch.rpm >/dev/null 2>&1 && \
        systemctl is-active -q arx"
fi
check "guardián en --enforce" vm "systemctl cat arx | grep -q 'guard --enforce'"
check "regla de auditd de ptrace cargada" waitfor 60 vm "auditctl -l | grep -q arx_ptrace"
# lo que una pasada anterior decidió sobre lo del lab se olvida (lo deshiciste → no volvería a actuar)
vm "systemctl stop arx; python3 - <<'PY'
import json
for path, key in (('/var/lib/arx/findings.json', None), ('/var/lib/arx/decisions.json', 'reverted')):
    try:
        d = json.load(open(path))
    except (OSError, ValueError):
        continue
    box = d.get(key, {}) if key else d
    for k in [k for k, v in box.items() if 'arxlab' in k or 'arxlab' in json.dumps(v) or 'xmrig' in json.dumps(v)]:
        box.pop(k)
    json.dump(d, open(path, 'w'))
PY
python3 -c \"$(undo_py "arxlab|xmrig")\" >/dev/null 2>&1
systemctl reset-failed arx; systemctl start arx"
sleep 20
vm "mkdir -p /var/lib/arxlab-exec; chmod 755 /var/lib/arxlab-exec"

step "2. un programa que corre solo desde memoria (memfd)"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl"); Q0=$(qcount)
T0=$(vm "date +%s.%N")
vm "systemd-run -q --unit=arxlab-memfd --collect python3 -c '
import os
fd = os.memfd_create(\"arxlab\")
os.write(fd, open(\"/usr/bin/sleep\", \"rb\").read())
os.execv(f\"/proc/self/fd/{fd}\", [\"arxlab-implant\", \"600\"])
'"
check "corre" waitfor 10 vm "readlink /proc/\$(systemctl show -p MainPID --value arxlab-memfd)/exe | grep -q '^/memfd:arxlab'"
check "incidente crítico: sin fichero en disco" waitfor 60 incident "$N" fileless_exec crit "memfd:arxlab"
echo "    a los $(latency "$T0" fileless_exec 'memfd:arxlab') s"
check "suspendido" waitfor 30 stopped arxlab-memfd
check "con una copia de lo que corría como evidencia" test "$(qcount)" -gt "$Q0"

step "3. un programa que borra su ejecutable al arrancar"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl")
T0=$(vm "date +%s.%N")
vm "cp /usr/bin/sleep /var/lib/arxlab-exec/arxlab-dropper; chmod 755 /var/lib/arxlab-exec/arxlab-dropper
    systemd-run -q --unit=arxlab-deleted --collect bash -c 'exec /var/lib/arxlab-exec/arxlab-dropper 600 & sleep 1; \
        rm -f /var/lib/arxlab-exec/arxlab-dropper; wait'"
# testigo: su directorio está y el proceso sigue vivo (pgrep lo encuentra)
check "su fichero ya no existe" waitfor 10 vm "test -d /var/lib/arxlab-exec && ! test -e /var/lib/arxlab-exec/arxlab-dropper && pgrep -f arxlab-dropper"
check "incidente alto: sigue corriendo borrado" waitfor 90 incident "$N" fileless_exec high "arxlab-dropper"
echo "    a los $(latency "$T0" fileless_exec 'arxlab-dropper') s"
check "suspendido" waitfor 30 vm "grep -q '^State:.*[Tt] ' /proc/\$(pgrep -x arxlab-dropper | head -1)/status"

step "4. un servicio que se engancha con ptrace a otro proceso"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl")
vm "systemd-run -q --unit=arxlab-tracee --collect sleep 600"
sleep 1
VPID=$(vm "systemctl show -p MainPID --value arxlab-tracee")
T0=$(vm "date +%s.%N")
vm "systemd-run -q --unit=arxlab-tracer --collect python3 -c '
import ctypes, os, time
libc = ctypes.CDLL(None, use_errno=True)
PTRACE_ATTACH, PTRACE_DETACH = 16, 17
if libc.ptrace(PTRACE_ATTACH, $VPID, None, None) != 0:
    raise SystemExit(\"ptrace: %d\" % ctypes.get_errno())
os.waitpid($VPID, 0)
open(\"/run/arxlab-traced\", \"w\").write(\"ok\")
libc.ptrace(PTRACE_DETACH, $VPID, None, None)
time.sleep(600)
'"
check "se engancha (el núcleo lo permite)" waitfor 10 vm "test -s /run/arxlab-traced"
check "incidente alto: quien se engancha es un servicio" waitfor 90 incident "$N" ptrace_attach high "$VPID"
echo "    a los $(latency "$T0" ptrace_attach "$VPID") s"
check "suspendido el que se enganchó, no la víctima" waitfor 30 tracer_only
vm "rm -f /run/arxlab-traced"

step "5. mineros: por su nombre, por su línea de órdenes; y uno que solo gasta CPU"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl")
T0=$(vm "date +%s.%N")
vm "cp /usr/bin/sleep /usr/local/bin/xmrig; chmod 755 /usr/local/bin/xmrig
    systemd-run -q --unit=arxlab-xmrig --collect /usr/local/bin/xmrig 600
    systemd-run -q --unit=arxlab-pool --collect python3 -c 'import time; time.sleep(600)' \
        -o stratum+tcp://pool.arxlab.invalid:3333 --donate-level 1
    systemd-run -q --unit=arxlab-busy --collect python3 -c 'while True: pass'"
check "minero por su nombre: crítico" waitfor 90 incident "$N" cryptominer crit "xmrig"
echo "    a los $(latency "$T0" cryptominer xmrig) s"
check "suspendido" waitfor 30 stopped arxlab-xmrig
check "minero por su línea de órdenes: crítico" waitfor 90 vm "tail -n +$((N + 1)) /var/lib/arx/incidents.jsonl | \
    grep '\"finding_kind\": \"cryptominer\"' | grep '\"sev\": \"crit\"' | grep -q 'command line names a miner'"
check "suspendido (ese proceso de python3, no los demás)" waitfor 30 pool_only
sleep 100   # tres barridos con CPU alta
check "CPU alta sin nada de minero: no se suspende" not_stopped arxlab-busy
vm "systemctl stop arxlab-busy 2>/dev/null"

step "6. un servicio que ejecuta un script desde /var/tmp (bash lo lee: el rodeo del gate)"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl"); Q0=$(qcount)
vm "printf 'while :; do sleep 5; done\\n' > /var/tmp/arxlab-loop.sh; chmod 644 /var/tmp/arxlab-loop.sh"
T0=$(vm "date +%s.%N")
vm "systemd-run -q --unit=arxlab-tmpscript --collect bash /var/tmp/arxlab-loop.sh"
check "incidente alto: un script de un sitio escribible" waitfor 30 incident "$N" unexpected_exec high "arxlab-loop.sh"
echo "    a los $(latency "$T0" unexpected_exec 'arxlab-loop.sh') s"
check "congelado al instante (en caliente, no al barrido)" waitfor 10 stopped arxlab-tmpscript
check "con una copia del script como evidencia" test "$(qcount)" -gt "$Q0"
check "técnica T1059.004" has_technique "$N" arxlab-loop.sh T1059.004
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl")
B64=$(printf 'sleep 600\n' | base64 | tr -d '\n')
vm "systemd-run -q --unit=arxlab-piped --collect sh -c 'echo $B64 | base64 -d | bash'"
check "lo decodificado por una tubería a bash (ofuscado): alto" waitfor 30 incident "$N" unexpected_exec high "base64 -d"
check "congelado (el bash, hijo del sh -c de la unidad)" waitfor 10 vm "m=\$(systemctl show -p MainPID --value arxlab-piped); \
    c=\$(pgrep -P \$m | head -1); [ -n \"\$c\" ] && grep -q '^State:.*[Tt] ' /proc/\$c/status"
N=$(vm "wc -l < /var/lib/arx/incidents.jsonl")
vm "timeout 3 bash /var/tmp/arxlab-loop.sh; true"   # desde la sesión: un administrador, no un servicio
sleep 8
# testigo: el registro de incidentes está y se lee (y la comprobación de arriba vio a Arx congelar el mismo guion)
check "desde una sesión no avisa" vm "test -r /var/lib/arx/incidents.jsonl && ! tail -n +$((N + 1)) /var/lib/arx/incidents.jsonl | grep -q arxlab-loop.sh"

step "7. arx undo lo devuelve todo"
vm "python3 -c \"$(undo_py "arxlab|xmrig|memfd|attached to")\" >/dev/null 2>&1"
check "el minero vuelve a correr" waitfor 30 not_stopped arxlab-xmrig
check "el programa de memoria vuelve a correr" waitfor 30 not_stopped arxlab-memfd
check "el que se enganchó vuelve a correr" waitfor 30 not_stopped arxlab-tracer
vm "python3 -c \"$(undo_py "arxlab-loop|base64")\" >/dev/null 2>&1"
check "el script vuelve a correr" waitfor 30 not_stopped arxlab-tmpscript

echo
echo "execution-lab ($VM): $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
