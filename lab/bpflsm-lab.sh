#!/usr/bin/env bash
# Lab del backend eBPF-LSM del gate (W5, experimental) con el servicio real, en núcleos con el LSM bpf activo
# (Debian 13 y Rocky 9 lo traen) y uno sin él (Ubuntu 24.04):
#   1. paquete de este árbol; gate en «prevent» con `backend bpf-lsm` (con la palabra del lab);
#   2. `arx gate` dice que decide el núcleo y cuántos cgroups de servicios protege;
#   3. un servicio vigilado que ejecuta un fichero de /dev/shm: EPERM desde el núcleo (no desde fanotify), el evento
#      del gate lo dice, y lo de /usr/bin sigue corriendo;
#   4. matar arx-gate (SIGKILL): el núcleo suelta el programa y ese mismo exec pasa (abierto por construcción); systemd
#      lo vuelve a arrancar y vuelve a decidir el núcleo;
#   5. en Ubuntu (sin el LSM bpf): `arx gate backend bpf-lsm` se niega y da la línea exacta para el arranque.
#   bash lab/bpflsm-lab.sh            ARX_BPF_VMS="arx-deb13" bash lab/bpflsm-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VMS=(${ARX_BPF_VMS:-arx-deb13 arx-rocky9})
NOBPF=${ARX_NOBPF_VM-arx-victim}      # ARX_NOBPF_VM= (vacío): sin el paso de Ubuntu
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
on() { local m=$1; shift; limactl shell "$m" sudo env ARX_LANG=en bash -c "$1"; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
PY='import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")'

save_cfg() {  # guarda la palabra y el gate de antes; pone la palabra del lab
    on "$1" "python3 - <<'PY'
import json, sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config
p = '/etc/arx/config.json'
c = json.load(open(p))
json.dump({'auth_word': c.get('auth_word'), 'gate': c.get('gate')}, open('/var/tmp/arxlab-bpf.json', 'w'))
c['auth_word'] = config.hash_word('labword')
json.dump(c, open(p, 'w'), indent=2)
PY"
}
restore_cfg() {
    on "$1" "systemctl stop arxlab-bpf arxlab-bpf2 2>/dev/null; rm -f /dev/shm/arxlab-tool /run/arxlab-bpf*.rc /run/arxlab-go
        python3 - <<'PY'
import json, os
if os.path.exists('/var/tmp/arxlab-bpf.json'):
    old = json.load(open('/var/tmp/arxlab-bpf.json'))
    p = '/etc/arx/config.json'
    c = json.load(open(p))
    for k, v in old.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    json.dump(c, open(p, 'w'), indent=2)
    os.unlink('/var/tmp/arxlab-bpf.json')
PY
        systemctl restart arx-gate" >/dev/null 2>&1
}
cleanup() { for m in "${VMS[@]}" ${NOBPF:+"$NOBPF"}; do restore_cfg "$m"; done; }
trap cleanup EXIT

install_pkg() {
    on "$1" "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc"
    git archive HEAD src packaging | limactl shell "$1" sudo tar xf - -C /tmp/arxsrc
    if on "$1" "command -v dpkg >/dev/null"; then
        on "$1" "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq auditd >/dev/null 2>&1"
        on "$1" "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1"
    else
        # la misma versión ya instalada: dnf no haría nada; rpm --force pone ESTE árbol
        on "$1" "dnf -y -q install audit rpm-build >/dev/null 2>&1; cd /tmp/arxsrc && packaging/build-rpm.sh >/dev/null 2>&1 \
            && rpm -Uvh --force dist/arx.noarch.rpm >/dev/null 2>&1"
    fi
}

for VM in "${VMS[@]}"; do
    step "$VM: paquete, gate en «prevent» con el backend del núcleo"
    check "paquete de este árbol instalado" install_pkg "$VM"
    check "el LSM bpf está activo aquí" on "$VM" "grep -q bpf /sys/kernel/security/lsm"
    save_cfg "$VM"
    on "$VM" "printf 'labword\n' | arx gate on >/dev/null 2>&1; printf 'labword\n' | arx gate prevent --force >/dev/null 2>&1
        printf 'labword\n' | arx gate backend bpf-lsm" > /dev/null 2>&1
    check "arx gate: decide el núcleo" waitfor 40 on "$VM" "arx gate | grep -q 'bpf-lsm (experimental): in the kernel'"
    on "$VM" "arx gate | grep 'backend'"

    step "$VM: un servicio que ejecuta desde /dev/shm"
    E0=$(on "$VM" "wc -l < /var/lib/arx/gate_events.jsonl 2>/dev/null || echo 0")   # solo lo de esta pasada
    on "$VM" "cp /usr/bin/true /dev/shm/arxlab-tool; chmod 755 /dev/shm/arxlab-tool; rm -f /run/arxlab-bpf*.rc /run/arxlab-go
        systemctl stop arxlab-bpf arxlab-bpf2 2>/dev/null
        systemd-run -q --unit=arxlab-bpf sh -c 'sleep 25; /dev/shm/arxlab-tool; echo \$? > /run/arxlab-bpf.rc; /usr/bin/true; echo \$? >> /run/arxlab-bpf.rc; sleep 600'"
    check "EPERM desde el núcleo (126 en el shell) y /usr/bin sigue" waitfor 60 on "$VM" "test \"\$(tr '\n' ' ' < /run/arxlab-bpf.rc)\" = '126 0 '"
    check "el evento del gate dice «en el núcleo»" waitfor 20 on "$VM" "tail -n +$((E0 + 1)) /var/lib/arx/gate_events.jsonl | \
        grep -q '\"backend\": \"bpf-lsm\"'"
    # testigo: el registro del gate trae el evento de bpf-lsm de arxlab-tool (la comprobación de arriba)
    check "fanotify no lo decidió (le dejó pasar al núcleo)" on "$VM" "! tail -n +$((E0 + 1)) /var/lib/arx/gate_events.jsonl | \
        grep arxlab-tool | grep -v bpf-lsm | grep -q '\"action\": \"denied\"'"

    step "$VM: arx-gate muere: el núcleo suelta el programa al instante"
    on "$VM" "systemd-run -q --unit=arxlab-bpf2 sh -c 'while ! test -e /run/arxlab-go; do sleep 0.05; done; /dev/shm/arxlab-tool; echo \$? > /run/arxlab-bpf2.rc; sleep 600'"
    sleep 20    # el servicio nuevo entra en el mapa del núcleo (se repasa cada 15 s)
    on "$VM" "systemctl kill -s KILL arx-gate; touch /run/arxlab-go"
    check "con el gate muerto, el exec pasa (abierto)" waitfor 20 on "$VM" "test \"\$(cat /run/arxlab-bpf2.rc)\" = 0"
    check "systemd lo vuelve a arrancar y decide el núcleo otra vez" waitfor 40 on "$VM" "systemctl is-active -q arx-gate && \
        arx gate | grep -q 'in the kernel'"
    restore_cfg "$VM"
done

if [ -n "$NOBPF" ]; then
step "$NOBPF: sin el LSM bpf, no se activa y explica por qué"
check "paquete de este árbol instalado" install_pkg "$NOBPF"
save_cfg "$NOBPF"
OUT=$(mktemp)
on "$NOBPF" "printf 'labword\n' | arx gate backend bpf-lsm" > "$OUT" 2>&1
check "se niega, con la línea exacta para el arranque" grep -q "lsm=.*,bpf" "$OUT"
rm -f "$OUT"
fi

echo
echo "bpflsm-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
