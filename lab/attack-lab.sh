#!/usr/bin/env bash
# Cobertura ATT&CK medida con Atomic Red Team (W12) en una VM Lima con el paquete de este árbol y el servicio real.
# Ejecuta técnicas de ataque DE VERDAD en la VM (cuentas, cron, módulos, cifrado…): solo en VMs de laboratorio.
#   bash lab/attack-lab.sh                       ARX_LIMA_VM=arx-rocky9 bash lab/attack-lab.sh
#   ARX_ATTACK_TECHNIQUES=T1053.003 bash lab/attack-lab.sh      (una sola técnica)
# El resultado queda en lab/attack/results/<vm>.json (fuera de git) y se imprime una tabla.
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VM:-arx-deb13}
COMMIT=${ARX_ATOMIC_COMMIT:-a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6}   # redcanaryco/atomic-red-team, 2026-11-06
TECHS=${ARX_ATTACK_TECHNIQUES:-T1053.003,T1098.004,T1136.001,T1543.002,T1546.004,T1548.001,T1574.006,T1685.006,T1685,T1685.004,T1686,T1105,T1059.004,T1486,T1547.006,T1037.004,T1003.008,T1110.001,T1496,T1505.003,T1556.003,T1548.003}
WAIT=${ARX_ATTACK_WAIT:-45}
CONTEXT=${ARX_ATTACK_CONTEXT:-service}     # service (un servicio comprometido) o session (un administrador)
OUT=lab/attack/results
mkdir -p "$OUT"
# En una VM de Lima (por defecto) o en un servidor por SSH (ARX_SSH="-F config host", p. ej. un VPS de pruebas):
#   ARX_SSH="-F ~/.ssh/field host" ARX_LIMA_VM=nombre-para-los-resultados bash lab/attack-lab.sh
# Con ARX_PACKAGE=/ruta/arx_all.deb (o .rpm) instala ese paquete (el de una release) en vez de construirlo aquí.
raw() {   # raw ORDEN: como root en la máquina, con la entrada estándar de aquí
    if [ -n "${ARX_SSH:-}" ]; then
        # shellcheck disable=SC2086
        ssh $ARX_SSH "sudo bash -c $(printf %q "$1")"
    else
        limactl shell "$VM" sudo bash -c "$1"
    fi
}
on() { raw "export ARX_LANG=en; $1"; }

cleanup() {
    on "rm -f /etc/arxlab-attack /tmp/atomics.py
        python3 - <<'PY'
import json, sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import response
try:
    before = set(json.load(open('/var/tmp/arxlab-attack-undo.json')))
except (OSError, ValueError):
    raise SystemExit
for u in response.undoable():
    if u['id'] and u['id'] not in before:
        print('undo', u['id'], response.undo(u['id'])[0])
PY
        rm -f /var/tmp/arxlab-attack-undo.json" 2>/dev/null | tail -20
}
trap cleanup EXIT

echo "▸ $VM: paquete de este árbol, auditd y PyYAML"
on "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc"
if [ -n "${ARX_PACKAGE:-}" ]; then
    raw "cat > /tmp/arxsrc/$(basename "$ARX_PACKAGE")" < "$ARX_PACKAGE"
else
    git archive HEAD src packaging | raw "tar xf - -C /tmp/arxsrc"
fi
PKG=$(basename "${ARX_PACKAGE:-}")
if on "command -v dpkg >/dev/null"; then
    on "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq auditd python3-yaml >/dev/null 2>&1"
    if [ -n "$PKG" ]; then
        on "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq /tmp/arxsrc/$PKG >/dev/null 2>&1"
    else
        on "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1"
    fi
else
    on "dnf -y -q install audit python3-pyyaml rpm-build >/dev/null 2>&1"
    if [ -n "$PKG" ]; then
        on "dnf -y -q install /tmp/arxsrc/$PKG >/dev/null 2>&1 || rpm -Uvh --force /tmp/arxsrc/$PKG >/dev/null 2>&1"
    else
        on "cd /tmp/arxsrc && packaging/build-rpm.sh >/dev/null 2>&1 && rpm -Uvh --force dist/arx.noarch.rpm >/dev/null 2>&1"
    fi
fi
on "systemctl is-active -q arx" || { echo "arx no está activo en $VM"; exit 1; }
MODE=$(on "systemctl cat arx | grep -q 'guard --enforce' && echo enforce || echo observe")
echo "  modo: $MODE · Atomic Red Team $COMMIT"
# lo que dejaron labs anteriores en esta VM (cuentas de prueba, paquetes) se acepta antes de medir: si no, la próxima
# vez que cambie /etc/passwd sale entero en la ventana de otra prueba (medido: «other» por cuentas de hace horas)
on "python3 - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import response
n = sum(1 for fp, e in list(response.load_findings().items())
        if isinstance(e, dict) and e.get('kind') == 'integrity' and not e.get('gone_at') and response.accept(fp))
print(f'  deriva de integridad anterior aceptada: {n}')
PY"
# un servidor de verdad tiene cortafuegos: una regla DROP de iptables que «Disable iptables» y «Modify/delete iptables
# firewall rules» puedan quitar (en una máquina recién creada no hay ninguna: vaciarla no quitaba nada). Se deja un
# barrido para que el guardián la vea como estado previo
on "command -v iptables >/dev/null || { (command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq iptables) || dnf -y -q install iptables-nft; } >/dev/null 2>&1
    iptables -C INPUT -p tcp --dport 23 -j DROP 2>/dev/null || iptables -A INPUT -p tcp --dport 23 -j DROP
    sleep 40"
on "touch /etc/arxlab-attack; python3 -c \"
import json, sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); from arx.modules import response
json.dump([u['id'] for u in response.undoable()], open('/var/tmp/arxlab-attack-undo.json', 'w'))\""
raw "cat > /tmp/atomics.py" < lab/attack/atomics.py

echo "▸ las pruebas (cada una: requisitos, comando, hasta ${WAIT} s de espera, limpieza)"
on "python3 /tmp/atomics.py --commit $COMMIT --techniques $TECHS --wait $WAIT --context $CONTEXT --out /tmp/atomics.json"
raw "cat /tmp/atomics.json" > "$OUT/$VM.$CONTEXT.json"
python3 - "$OUT/$VM.$CONTEXT.json" "$VM" "$MODE · $CONTEXT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rows = d["rows"]
n = {k: sum(1 for r in rows if r["result"] == k) for k in ("detected", "other", "missed", "skipped", "failed")}
ran = n["detected"] + n["other"] + n["missed"]
print(f"\n{sys.argv[2]} ({sys.argv[3]}): {ran} pruebas ejecutadas · detectadas con su técnica {n['detected']} · "
      f"vistas con otra {n['other']} · sin nada {n['missed']} · no aplicables {n['skipped'] + n['failed']}")
for r in rows:
    if r["result"] not in ("skipped", "failed"):
        inc = (r.get("incidents") or [{}])[0]
        print(f"  {r['technique']:10} {r['result']:8} {str(r.get('seconds') or ''):>5}  {str(r.get('name'))[:60]:60} "
              f"{inc.get('sev') or ''} {','.join(inc.get('mitre') or [])}")
PY
