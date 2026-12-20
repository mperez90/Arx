#!/bin/bash
# Dentro de la VM, como root: Arx de la versión anterior (su paquete), en guardia y con cuentas; config.json pasado a
# mano a UTF-16 con una clave repetida y accounts.json con la marca BOM y una clave repetida (y su copia .bak con otra);
# después, el paquete nuevo. Lo llama lab/migrate-upgrade-lab.sh.
#   upgrade.sh deb|rpm OLD NEW
set -u
KIND=$1; OLD=$2; NEW=$3
ACCT=labadmin
KEY="una clave larga del laboratorio"
PASS=0; FAIL=0
ok() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
bad() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
PY=$(command -v python3.14 || command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3)

remove_arx() {
    systemctl disable --now arx arx-gate arx-firewall >/dev/null 2>&1
    pkill -9 -f "[a]rx.pyz" 2>/dev/null
    rm -rf /etc/arx /var/lib/arx /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
        /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/arx.service.d /run/arx
    if [ "$KIND" = deb ]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    else
        dnf -y -q remove arx >/dev/null 2>&1
    fi
    rm -rf /usr/lib/arx; nft delete table inet arx 2>/dev/null; systemctl daemon-reload
}
install_pkg() {
    if [ "$KIND" = deb ]; then DEBIAN_FRONTEND=noninteractive dpkg -i "$1"; else dnf -y install "$1"; fi
}
strict() {   # el cargador de la versión instalada lee el fichero
    "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); from arx import config; config.read_strict('$1')"
}
lenient() {  # como leía la versión anterior
    "$PY" -c "import json, sys; print(json.dumps(json.loads(open('$1', 'rb').read()), sort_keys=True))"
}

same_keys() {   # same_keys FICHERO ANTES CLAVE…: esas claves valen lo mismo
    local f=$1 before=$2; shift 2
    "$PY" -c "import json, sys
now = json.loads(open('$f', 'rb').read()); old = json.loads(open('$before').read())
bad = [k for k in sys.argv[1:] if now.get(k) != old.get(k)]
print('    distinto:', bad) if bad else None
sys.exit(1 if bad else 0)" "$@"
}
same_accounts() {
    "$PY" -c "import json, sys
now = json.loads(open('$1', 'rb').read())['accounts']; old = json.loads(open('$2').read())['accounts']
sys.exit(0 if {n: a.get('role') for n, a in now.items()} == {n: a.get('role') for n, a in old.items()} else 1)"
}

remove_arx
echo "▸ la versión anterior"
install_pkg "$OLD" >/tmp/arxlab-mig-old.log 2>&1 || { bad "no se instaló $OLD"; tail -5 /tmp/arxlab-mig-old.log; exit 1; }
( umask 077; printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block"}\n' \
    "$ACCT" "$KEY" > /root/answers.json )
arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json
arx service install >/dev/null 2>&1
sleep 8
echo "  antes: $(arx --version 2>/dev/null | head -1) · arx $(systemctl is-active arx) · arx-gate $(systemctl is-active arx-gate)"
check "la versión anterior gobierna con cuentas" grep -q '"accounts_since"' /etc/arx/config.json
[ -f /etc/arx/config.json.bak ] || cp /etc/arx/config.json /etc/arx/config.json.bak

echo "▸ lo editado a mano que la versión anterior leía"
"$PY" - <<'PYEDIT'
import json
def dup(text_obj):
    k = next(iter(text_obj))
    return json.dumps(text_obj)[:-1] + ", " + json.dumps(k) + ": " + json.dumps(text_obj[k]) + "}"
p = "/etc/arx/config.json"
d = json.load(open(p, "rb"))
open(p, "wb").write(dup(d).encode("utf-16"))                       # UTF-16, con una clave repetida
p = "/etc/arx/config.json.bak"
d = json.load(open(p, "rb"))
open(p, "wb").write(dup(d).encode())                               # la copia, con una clave repetida
p = "/etc/arx/accounts.json"
d = json.loads(open(p, "rb").read())
open(p, "wb").write(b"\xef\xbb\xbf" + dup(d).encode())             # BOM y una clave repetida
PYEDIT
lenient /etc/arx/config.json > /root/cfg.before
lenient /etc/arx/accounts.json > /root/acc.before
check "config.json es UTF-16 y la versión anterior lo lee" test -s /root/cfg.before
check "accounts.json lleva BOM y la versión anterior lo lee" test -s /root/acc.before

echo "▸ el paquete nuevo"
install_pkg "$NEW" >/tmp/arxlab-mig-new.log 2>&1
RC=$?
sed 's/^/    | /' /tmp/arxlab-mig-new.log | grep -iE "arx:|rewritten|reescrito|error|fail" | head -20
check "el paquete nuevo se instala" test "$RC" = 0
check "la actualización dice que pasó config.json" grep -q "config.json was rewritten" /tmp/arxlab-mig-new.log
check "la actualización dice que pasó accounts.json" grep -q "accounts.json was rewritten" /tmp/arxlab-mig-new.log
check "la actualización dice que pasó config.json.bak" grep -q "config.json.bak was rewritten" /tmp/arxlab-mig-new.log
check "config.json lo lee el cargador estricto" strict /etc/arx/config.json
check "accounts.json lo lee el cargador estricto" strict /etc/arx/accounts.json
check "config.json.bak lo lee el cargador estricto" strict /etc/arx/config.json.bak
check "config.json dice lo mismo que antes (lo que decide)" same_keys /etc/arx/config.json /root/cfg.before \
    protect accounts_since lang accounts
check "accounts.json dice lo mismo que antes (cuentas y papeles)" same_accounts /etc/arx/accounts.json /root/acc.before
check "los originales, guardados aparte" bash -c "[ \$(ls /etc/arx/*.pre-0.1.2-* 2>/dev/null | wc -l) -ge 3 ]"
check "nada se apartó como dañado" bash -c "! ls /etc/arx/*.corrupt-* >/dev/null 2>&1"
check "la marca de esta versión" grep -q . /var/lib/arx/.state-migrated
sleep 10
check "arx activo" systemctl is-active --quiet arx
check "arx-gate activo" systemctl is-active --quiet arx-gate
check "el gate tiene las cuentas" "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
r = selfprotect.ask_gate({'op': 'status'}, timeout=10) or {}
sys.exit(0 if r.get('accounts') else 1)"
check "arx status responde" arx status
echo "  después: $(arx --version 2>/dev/null | head -1)"

echo "▸ escrito con el gate parado"
sleep 5
systemctl stop arx-gate
"$PY" - <<'PYSTOP'
import json
p = "/etc/arx/config.json"
d = json.load(open(p, "rb"))
d.setdefault("modules", {})["guard"] = "observe"      # afloja: pide cuenta
open(p, "w").write(json.dumps(d))
PYSTOP
MARK_T=$(date -u +%Y-%m-%dT%H:%M:%S)
systemctl start arx-gate
sleep 3
check "arx-gate vuelve a arrancar" systemctl is-active --quiet arx-gate
check "el gate no avala lo escrito con él parado" "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
r = selfprotect.ask_gate({'op': 'attest', 'file': 'config'}, timeout=10) or {}
sys.exit(0 if r.get('same') is False else 1)"
seen=1
for _ in $(seq 30); do
    if grep -q "changed while Arx's gate was not running" /var/lib/arx/incidents.jsonl 2>/dev/null; then seen=0; break; fi
    sleep 3
done
check "aviso crítico de «cambiado con el gate parado»" test "$seen" = 0
remove_arx
echo "migrate-upgrade ($KIND): $PASS bien, $FAIL mal"
[ "$FAIL" = 0 ]
