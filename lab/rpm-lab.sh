#!/usr/bin/env bash
# Lab RPM (W9, 0.1.0): Arx con su .rpm en un host EL de verdad (Rocky/Alma 9-10, Fedora), SELinux en enforcing.
#   1. el paquete: deja la VM sin Arx, construye el .rpm DENTRO (rpmbuild del propio host) y lo instala con dnf;
#      `arx --version` y `arx doctor` dicen «package (rpm)»;
#   2. en guardia: setup sin terminal, recon, learn ×3, seal, service install --enforce; arx y arx-gate activos;
#      `arx doctor` sin fallos; el log de incidentes encadenado e intacto;
#   3. sin falsos positivos: dnf install, reinstall y remove de paquetes firmados (con scriptlets): nada high/crit;
#   4. lo propio de EL: setenforce 0 → crit; semanage permissive -a → high; un repositorio nuevo sin gpgcheck → crit;
#   5. el vault devuelve con su etiqueta: un fichero de cron.d con una etiqueta que no es la de la política, cambiado
#      por el «atacante» (contenido, dueño, modo y etiqueta), vuelve con la suya, root y su modo;
#   6. actualización a otra versión con dnf: gate y guardián paran y vuelven, sin incidentes;
#   7. ninguna denegación de SELinux para Arx en todo el lab (y `arx doctor` lo dice);
#   8. desinstalar: dnf remove → ni unidades, ni tabla nft, ni drop-ins.
# Instala Arx en el sistema: solo en una VM desechable.
#
#   bash lab/rpm-lab.sh            ARX_LIMA_EL=arx-alma10 bash lab/rpm-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_EL:-arx-rocky9}
WORD=palabra-del-lab
WAIT=${ARX_RPM_WAIT:-90}
PASS=0; FAIL=0
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
now() { vb 'date -u +%Y-%m-%dT%H:%M:%S'; }
# incidentes desde MARCA con gravedad en SEVS y el texto PATRÓN (sale 0 si hay alguno)
inc() { vb "python3 /tmp/arxlab/inc.py '$1' '${2:-}' '${3:-high,crit}'"; }
wait_inc() {  # wait_inc MARCA PATRÓN SEVS
    local end=$((SECONDS + WAIT))
    while [ $SECONDS -lt $end ]; do inc "$1" "$2" "$3" >/dev/null 2>&1 && return 0; sleep 5; done
    return 1
}
no_inc() { ! inc "$1" "${2:-}" "${3:-high,crit}"; }

limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1

step "1. el paquete"
vb 'dnf -y -q remove arx >/dev/null 2>&1; systemctl disable --now arx arx-gate arx-firewall 2>/dev/null
  rm -rf /etc/arx /var/lib/arx /tmp/arxsrc /tmp/arxlab /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
    /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/*arx* /etc/cron.d/arxlab \
    /etc/yum.repos.d/arxlab.repo /usr/bin/arx /usr/lib/arx
  nft delete table inet arx 2>/dev/null; systemctl daemon-reload
  dnf -y -q install rpm-build python3.11 nftables audit policycoreutils-python-utils >/dev/null 2>&1
  systemctl enable --now auditd >/dev/null 2>&1; mkdir -p /tmp/arxsrc /tmp/arxlab'
git archive HEAD src packaging | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
limactl shell "$VM" sudo tee /tmp/arxlab/inc.py >/dev/null <<'EOF'
import json, sys
since, pat, sevs = sys.argv[1], sys.argv[2], set(sys.argv[3].split(","))
n = 0
try:
    lines = open("/var/lib/arx/incidents.jsonl", encoding="utf-8", errors="replace").readlines()
except OSError:
    lines = []
for line in lines:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if str(e.get("at", "")) < since:
        continue
    if e.get("sev") in sevs and (not pat or pat in json.dumps(e, ensure_ascii=False)):
        n += 1
        print("   ", e.get("sev"), e.get("kind"), str(e.get("detail") or e.get("result") or "")[:160])
sys.exit(0 if n else 1)
EOF
vb 'cd /tmp/arxsrc && bash packaging/build-rpm.sh 0.1.0rc2 >/dev/null && cp dist/arx.noarch.rpm /tmp/arxlab/a.rpm &&
  bash packaging/build-rpm.sh 0.1.0rc3 >/dev/null && cp dist/arx.noarch.rpm /tmp/arxlab/b.rpm'
check "el .rpm se construye en el propio host" vb 'test -s /tmp/arxlab/a.rpm && test -s /tmp/arxlab/b.rpm'
check "dnf lo instala (con python3.11 y audit como dependencias)" vb 'dnf -y -q install /tmp/arxlab/a.rpm >/dev/null 2>&1 && rpm -q arx >/dev/null'
check "arx --version" vb 'arx --version | grep -q "^Arx "'
check "doctor: package (rpm)" vb 'arx doctor 2>&1 | grep -q "package (rpm)"'

step "2. en guardia"
T0=$(now)
vb "printf '{\"lang\": \"en\"}' > /tmp/arxlab/answers.json; echo $WORD | arx setup --answers /tmp/arxlab/answers.json --word-stdin >/dev/null 2>&1"
vb 'printf "*/30 * * * * root /usr/bin/true\n" > /etc/cron.d/arxlab; chmod 644 /etc/cron.d/arxlab; chcon -t etc_t /etc/cron.d/arxlab'
vb 'arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1'
vb 'arx service install --enforce >/dev/null 2>&1'
check "arx.service activo" v systemctl is-active -q arx
check "arx-gate activo" v systemctl is-active -q arx-gate
sleep 40
check "doctor sin fallos" vb 'arx doctor >/tmp/arxlab/doctor.txt 2>&1; ! grep -q "✗" /tmp/arxlab/doctor.txt'
grep_doctor() { vb "grep -q '$1' /tmp/arxlab/doctor.txt"; }
check "doctor: SELinux enforcing" grep_doctor "SELinux enforcing"
check "el log de incidentes encadenado e intacto" vb 'arx log verify >/dev/null 2>&1'
check "ningún high/crit al ponerse en guardia" no_inc "$T0"

step "3. sin falsos positivos con dnf"
T1=$(now)
vb 'dnf -y -q install tree tmux >/dev/null 2>&1; dnf -y -q reinstall tree >/dev/null 2>&1; dnf -y -q remove tmux >/dev/null 2>&1'
sleep 70
check "dnf install, reinstall y remove: nada high/crit" no_inc "$T1"

step "4. lo propio de EL"
T2=$(now)
v setenforce 0
check "setenforce 0 → crit" wait_inc "$T2" "selinux:permissive" crit
v setenforce 1
T3=$(now)
v semanage permissive -a httpd_t >/dev/null 2>&1
check "semanage permissive -a httpd_t → high" wait_inc "$T3" "selinux-permissive:httpd_t" high
v semanage permissive -d httpd_t >/dev/null 2>&1
T4=$(now)
vb 'printf "[arxlab]\nname=lab\nbaseurl=http://203.0.113.7/repo\ngpgcheck=0\nenabled=1\n" > /etc/yum.repos.d/arxlab.repo'
check "un repositorio nuevo sin gpgcheck → crit" wait_inc "$T4" "arxlab.repo" crit
vb 'rm -f /etc/yum.repos.d/arxlab.repo'

step "5. el vault devuelve con su etiqueta"
T5=$(now)
vb 'printf "* * * * * root /tmp/.x\n" > /etc/cron.d/arxlab; chown 1000:1000 /etc/cron.d/arxlab; chmod 666 /etc/cron.d/arxlab
  chcon -t tmp_t /etc/cron.d/arxlab'
check "el cambio se ve" wait_inc "$T5" "cron.d/arxlab" "high,crit"
vb 'python3.11 - <<EOF
import sys
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import response
ids = [p["id"] for p in response.list_pending() if "arxlab" in str(p)]
for i in ids[-1:]:
    print("    ", (response.authorize_pending(i) or {}).get("executed"))
EOF'
check "vuelve su contenido" vb 'grep -q "/usr/bin/true" /etc/cron.d/arxlab'
check "vuelve su etiqueta (etc_t, la respaldada, no la de la política)" vb 'ls -Z /etc/cron.d/arxlab | grep -q ":etc_t:"'
check "vuelve de root con 0644" vb '[ "$(stat -c %U:%a /etc/cron.d/arxlab)" = "root:644" ]'

step "6. actualización con dnf"
PIDS=$(vb 'systemctl show -p MainPID --value arx arx-gate | tr "\n" " "')
T6=$(now)
check "dnf upgrade" vb 'dnf -y -q upgrade /tmp/arxlab/b.rpm >/dev/null 2>&1 && rpm -q arx | grep -q rc3'
check "arx y arx-gate vuelven" vb 'systemctl is-active -q arx && systemctl is-active -q arx-gate'
check "con procesos nuevos" vb "[ \"\$(systemctl show -p MainPID --value arx arx-gate | tr '\n' ' ')\" != '$PIDS' ]"
sleep 40
check "ningún high/crit por actualizar" no_inc "$T6"

step "7. SELinux"
check "ninguna denegación (AVC) de Arx en todo el lab" vb '! ausearch -m AVC -ts today -c python3.11 >/dev/null 2>&1'
check "doctor: sin denegaciones para Arx" vb 'arx doctor 2>&1 | grep -q "no SELinux denial for Arx"'

step "8. desinstalar"
check "dnf remove" vb 'dnf -y -q remove arx >/dev/null 2>&1; ! rpm -q arx >/dev/null'
check "sin unidades de Arx" vb '! ls /etc/systemd/system/arx*.service /etc/systemd/system/arx-maintenance.slice 2>/dev/null | grep -q .'
check "sin tabla nft de Arx" vb '! nft list tables | grep -q "inet arx"'
check "sin drop-ins de Arx" vb '! ls /etc/systemd/system/*.service.d/ 2>/dev/null | grep -q arx'

vb 'rm -f /etc/cron.d/arxlab; dnf -y -q remove tree >/dev/null 2>&1'
echo
echo "rpm-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
