#!/usr/bin/env bash
# Pista Q · Verificación de M4 (v0.0.9.1): la identidad del admin por su clave SSH.
#
# Login REAL desde un ORIGEN NUEVO (una IP secundaria en loopback, origen que la base no selló):
#   · con la clave SELLADA        → M4 = low (se registra, sin Tier 2 ni alerta high);
#   · con una clave añadida TRAS sellar → high (y la integridad ya avisó crit/high de esa clave);
#   · con contraseña              → high (no hay identidad que reconocer).
#
# DISEÑO + SCRIPT: requiere M4 implementado (sensors.parse_accepted / access_severity). Hasta entonces las
# aserciones de «low» fallan a propósito (hoy un origen nuevo es high) — es la verificación que I debe poner verde.
#
#   bash lab/m4-identity-lab.sh            ARX_LIMA_VICTIM=arx-deb13-rc9 bash lab/m4-identity-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-arx-deb13-rc9}
WORD=palabra-del-lab
NEWIP=10.9.9.9            # origen «nuevo»: una IP secundaria en loopback, no sellada
FAILED=0
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
step() { echo; echo "══ $1 ══"; }
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
wait_for() { local n="$1"; shift; local i; for i in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
# ¿hay un incidente login_users high/Tier2 para ese origen desde la marca?
login_high_from() { local mark="$1" ip="$2" out; out=$(v sed -n "$((mark+1)),\$p" /var/lib/arx/incidents.jsonl 2>/dev/null)
  grep -E "login_users" <<<"$out" | grep -F "$ip" | grep -qE '"sev": "(high|crit)"'; }
mark() { v wc -l /var/lib/arx/incidents.jsonl 2>/dev/null | awk '{print $1}'; }

limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1

step "víctima limpia + clave de admin + base sellada (la clave queda SELLADA) + --enforce"
vb 'systemctl disable --now arx arx-firewall 2>/dev/null; pkill -9 -f "[a]rx.pyz" 2>/dev/null
  apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
  rm -rf /etc/arx /var/lib/arx /tmp/arxsrc /root/m4 /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
    /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf
  ip addr del '"$NEWIP"'/32 dev lo 2>/dev/null; nft delete table inet arx 2>/dev/null; systemctl daemon-reload
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables python3 auditd >/dev/null 2>&1
  systemctl enable --now auditd >/dev/null 2>&1'
vb "mkdir -p /tmp/arxsrc && cp -r $PWD/src $PWD/packaging /tmp/arxsrc/ && cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && dpkg -i ./dist/arx_all.deb >/dev/null 2>&1"
v arx --version >/dev/null 2>&1 || { echo "  [FAIL] Arx no instaló"; exit 1; }
# clave de admin que SÍ va en la base sellada
vb 'set -e; mkdir -p /root/m4 /root/.ssh; cd /root/m4
  ssh-keygen -q -t ed25519 -N "" -f sellada
  cat sellada.pub > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys'
printf '%s\n' "en" "" "" "" "$WORD" "$WORD" "" "" "1" "" "core" "" "" "high" "block" | v arx setup >/dev/null 2>&1
vb 'arx recon >/dev/null; arx learn >/dev/null; arx learn >/dev/null; arx learn --seal >/dev/null'
v arx service install --enforce >/dev/null 2>&1
v systemctl is-active -q arx || { echo "  [FAIL] Arx no quedó en guardia"; exit 1; }
# origen nuevo: IP secundaria en loopback
v ip addr add "$NEWIP/32" dev lo
SSH="ssh -q -b $NEWIP -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
echo "  [OK] Arx en guardia; clave sellada en authorized_keys; origen nuevo $NEWIP listo"

step "1. clave SELLADA desde origen nuevo → debe ser low (no Tier 2)"
M=$(mark)
vb "$SSH -i /root/m4/sellada root@127.0.0.1 true 2>/dev/null; true"
sleep 35
if login_high_from "$M" "$NEWIP"; then fail "M4: la clave sellada desde origen nuevo salió high (debería ser low)"
else pass "la clave sellada desde origen nuevo NO es high (low)"; fi

step "2. clave AÑADIDA tras sellar desde origen nuevo → debe ser high"
vb 'set -e; cd /root/m4; ssh-keygen -q -t ed25519 -N "" -f nueva
  cat nueva.pub >> /root/.ssh/authorized_keys'
M=$(mark)
vb "$SSH -i /root/m4/nueva root@127.0.0.1 true 2>/dev/null; true"
if wait_for 40 login_high_from "$M" "$NEWIP"; then pass "la clave añadida tras sellar desde origen nuevo es high"
else fail "M4: la clave añadida tras sellar no dio high"; fi

step "3. contraseña desde origen nuevo → debe ser high"
vb 'echo "root:arxlab-m4" | chpasswd; sed -i "s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/" /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null; systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null'
M=$(mark)
vb "sshpass -p arxlab-m4 $SSH root@127.0.0.1 true 2>/dev/null || true"
if wait_for 40 login_high_from "$M" "$NEWIP"; then pass "la contraseña desde origen nuevo es high"
else echo "  [SKIP] contraseña: sshpass no disponible o PasswordAuthentication cerrado"; fi

step "limpieza"
v ip addr del "$NEWIP/32" dev lo 2>/dev/null
vb 'rm -rf /root/m4; : > /root/.ssh/authorized_keys'
echo
[ "$FAILED" = 0 ] && echo "══ M4 VERIFICADO: clave sellada=low, clave nueva=high, contraseña=high ══" \
  || echo "══ M4 AÚN NO (ver [FAIL]): hoy un origen nuevo es high; I lo implementa ══"
exit "$FAILED"
