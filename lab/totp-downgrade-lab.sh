#!/usr/bin/env bash
# Lab de la bajada de versión sin perder los secretos TOTP (verificación de 0c8abc4), en UNA VM Lima con bpf-lsm (por
# defecto cobr-d13, Debian 13): el paquete de este árbol (con la versión 0.1.2rc90, para que 0.1.1.1 sea anterior), los
# secretos con el gate y guardados en el núcleo; el permiso de bajar (con la cuenta) los devuelve a secrets.json; la
# bajada REAL al paquete publicado de 0.1.1.1 (gh release download v0.1.1.1); en 0.1.1.1 el código de la cuenta vale.
#   bash lab/totp-downgrade-lab.sh      (ARX_LAB_VM=otra para usar otra VM; ARX_LAB_KEEP=1 para dejarla encendida)
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-cobr-d13}
ACCT=labadmin
KEY="una clave larga del laboratorio"
SUB=lab-ops
SUBKEY="una clave larga del subadmin del laboratorio"
PASS=0; FAIL=0
W=$(mktemp -d)
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
on() { limactl shell "$VM" sudo env ARX_LANG=en bash -c "$1"; }
# testigo: cat lo intentó y el núcleo contestó que no (EPERM o EACCES), no que el fichero no esté
denied_read() { on "cat '$1' 2>&1 >/dev/null | grep -qE 'Operation not permitted|Permission denied'"; }
# un código NUEVO de una cuenta, con su secreto tomado como lo haría la persona: el fichero de alta de `arx setup` o el
# que el lab guardó al dar de alta al subadmin (secrets.json ya no lo tiene en cuanto el gate lo toma)
fresh() {
    local who=$1 w; w=$(( $(date +%s) / 30 ))
    if [ "$w" = "$(cat "$W/win-$who" 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
    echo "$w" > "$W/win-$who"
    on "python3 -c \"import base64,time,hmac,hashlib,struct,os,re
s=''
if os.path.exists('/root/lab-totp-$who'): s=open('/root/lab-totp-$who').read().strip()
if not s: s=re.search('secret=([A-Z2-7]+)', open('/etc/arx/enroll-$who.txt').read()).group(1)
h=hmac.new(base64.b32decode(s),struct.pack('>Q',int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15
print(str((struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%10**6).zfill(6))\""
}
acct() { local c; c=$(fresh "$ACCT"); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_LANG=en ARX_ACCOUNT="$ACCT" arx "$@" 2>&1; }
disk_has() { on "python3 -c \"import json,sys; d=json.load(open('/etc/arx/secrets.json')).get('accounts_totp') or {}; sys.exit(0 if '$1' in d else 1)\""; }
disk_gone() { ! disk_has "$1"; }
# verificación de c0dbcc0: «config set lang» fallaba («unknown key lang») y el grep casaba con el error. Una orden que
# de verdad pide clave y código y dice si se hizo: abrir la ventana («Open for») y cerrarla en seguida
code_ok() {
  local R; R=$(acct protect unlock); on "arx protect lock >/dev/null 2>&1"
  grep -q 'Open for' <<<"$R" && return 0
  sed 's/^/    · /' <<<"$R" | tail -6 >&2; return 1
}

wipe() {
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && test -s /etc/arx/enroll-$ACCT.txt" >/dev/null 2>&1 \
        && acct authorize-upgrade --remove >/dev/null 2>&1
    on "arx service uninstall >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq arx >/dev/null 2>&1; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ el paquete no se quitó con su permiso (se fuerza)'"
    on "systemctl disable --now arx arx-gate arx-firewall arx-revive.timer >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive dpkg -P --force-all arx >/dev/null 2>&1
        rm -f /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer /etc/systemd/system/arx-maintenance.slice
        rm -rf /etc/systemd/system/arx.service.d; systemctl daemon-reload; systemctl reset-failed
        rm -rf /etc/arx /var/lib/arx /usr/lib/arx /run/arx /tmp/arxsrc /root/answers.json /root/lab-totp-*
        nft delete table inet arx 2>/dev/null; rm -f /etc/audit/rules.d/50-arx.rules; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ arx sigue instalado' || echo '  la VM queda sin Arx'"
}
cleanup() {
    step "limpieza"
    wipe
    rm -rf "$W"
    if [ "${ARX_LAB_KEEP:-0}" != 1 ]; then limactl stop "$VM" >/dev/null 2>&1 && echo "  $VM parada"; fi
}
trap cleanup EXIT

OLDDEB="$W/arx_0.1.1.1_all.deb"
step "0. el paquete publicado de 0.1.1.1"
check "descargado (gh release download v0.1.1.1)" bash -c "gh release download v0.1.1.1 -p arx_all.deb -O '$OLDDEB' >/dev/null 2>&1 && test -s '$OLDDEB'"

step "1. el paquete de este árbol (0.1.2rc90) en $VM, el superadmin y la autoprotección"
limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1
check "bpf-lsm en el núcleo" on "grep -qw bpf /sys/kernel/security/lsm"
if on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]'" >/dev/null 2>&1; then echo "  restos de una pasada anterior: se limpian"; wipe; fi
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --exclude __pycache__ -cf - src packaging \
    | limactl shell "$VM" sudo bash -c 'rm -rf /tmp/arxsrc && mkdir -p /tmp/arxsrc && tar xf - -C /tmp/arxsrc 2>/dev/null'
limactl copy "$OLDDEB" "$VM:/tmp/arx_0.1.1.1_all.deb" >/dev/null 2>&1
on "sed -i 's/^__version__ = .*/__version__ = \"0.1.2rc90\"/' /tmp/arxsrc/src/arx/__init__.py"
check "paquete construido e instalado (0.1.2~rc90)" on "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq ./dist/arx_all.deb >/dev/null 2>&1 && \
    dpkg -l arx | grep -q '^ii  arx  *0.1.2~rc90'"
on "umask 077; cat > /root/answers.json" <<JSON
{"lang": "en", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high",
 "ip_response": "block"}
JSON
on "arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json"
on "arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1; arx protect on >/dev/null 2>&1
    arx service install >/dev/null 2>&1"
check "el guardián y el gate en marcha" waitfor 30 on "systemctl is-active -q arx && systemctl is-active -q arx-gate"
check "los secretos, con el gate (fuera de secrets.json)" waitfor 120 disk_gone "$ACCT"
check "guardados en el núcleo: root no abre el fichero" denied_read /var/lib/arx/gate-totp.json

step "2. el permiso de bajar a 0.1.1.1 (con la cuenta) devuelve los secretos"
R=$(acct authorize-upgrade --to 0.1.1.1)
check "permiso dado y lo dice" bash -c "echo \"$R\" | grep -q 'back in /etc/arx/secrets.json'"
check "el secreto del superadmin, otra vez en secrets.json" disk_has "$ACCT"
check "secrets.json sigue 0600" on "test \"\$(stat -c %a /etc/arx/secrets.json)\" = 600"
check "la clave de la cuenta, con el coste de scrypt que 0.1.1.1 comprueba (2^15)" on \
    "python3 -c \"import json, sys; sys.exit(0 if json.load(open('/etc/arx/accounts.json'))['accounts']['$ACCT']['pw']['n'] == 32768 else 1)\""
sleep 40
check "el guardián no lo vuelve a quitar mientras dura el permiso" disk_has "$ACCT"

step "3. la bajada real a 0.1.1.1"
check "apt instala 0.1.1.1 (con el permiso)" on "DEBIAN_FRONTEND=noninteractive timeout 600 apt-get -o DPkg::Lock::Timeout=300 \
    install -y -qq --allow-downgrades /tmp/arx_0.1.1.1_all.deb >/dev/null 2>&1; dpkg -l arx | grep -q '^ii  arx  *0.1.1.1'"
# testigo: 0.1.1.1 quedó instalada (la de arriba); bpffs montado y /var/lib/arx en su sitio
check "sin el fichero del gate ni su guarda en el núcleo" on "mountpoint -q /sys/fs/bpf && test -d /var/lib/arx && ! test -e /var/lib/arx/gate-totp.json && \
    ! ls -d /sys/fs/bpf/arx-sec-* >/dev/null 2>&1"
check "el guardián de 0.1.1.1 en marcha" waitfor 60 on "systemctl is-active -q arx"
check "el secreto sigue en secrets.json" disk_has "$ACCT"
check "en 0.1.1.1, el código del superadmin vale (protect unlock: «Open for»)" code_ok

echo
echo "totp-downgrade-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
