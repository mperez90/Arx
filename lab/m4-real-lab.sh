#!/usr/bin/env bash
# M4 (pista I) · verificación en un host REAL de lo que el lab de Q (m4-identity-lab.sh) no puede ver: que el acceso
# con la clave sellada deja un incidente `login_known` (low, Tier 0) con su huella y su `ses`/`auid`, que un acceso
# peor desde el MISMO origen (contraseña) no se pierde detrás, y que un certificado de una CA sellada en `ssh_ca`
# (TrustedUserCAKeys) es low y una CA añadida después es crit. Los pasos de Q solo comprueban «no es high», que
# también se cumple si Arx no vio el acceso.
#
# Requiere una VM limpia (sin Arx), con sshd. Deja la VM limpia al salir.
#   ARX_LIMA_VICTIM=arx-victim bash lab/m4-real-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-arx-victim}
SETTLE=${M4_SETTLE:-45}
PW=palabra-del-lab
FAILED=0
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
step() { echo; echo "══ $1 ══"; }
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
wait_for() { local n="$1"; shift; local i; for i in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }

clean() {
  vb 'systemctl disable --now arx arx-firewall 2>/dev/null; pkill -9 -f "[a]rx.pyz" 2>/dev/null
    apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /etc/arx /var/lib/arx /tmp/arxsrc /root/m4 /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
      /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf \
      /etc/ssh/m4-ca.pub /etc/ssh/sshd_config.d/10-m4.conf /tmp/m4askpass.sh
    for i in 1 2 3; do ip addr del 10.9.9.$i/32 dev lo 2>/dev/null; done
    pkill -u m4user 2>/dev/null; sleep 2   # sus sesiones (sleep) siguen vivas: sin esto userdel se niega
    userdel -r m4user >/dev/null 2>&1; : > /root/.ssh/authorized_keys
    nft delete table inet arx 2>/dev/null; systemctl daemon-reload; systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; true' >/dev/null 2>&1
}
trap clean EXIT

# incidentes de la VM que mencionan `$1`, como una línea JSON por incidente
incidents() { vb "python3 -c '
import json
for l in open(\"/var/lib/arx/incidents.jsonl\"):
    e = json.loads(l)
    if e.get(\"kind\") == \"incident\" and \"$1\" in json.dumps(e, ensure_ascii=False):
        print(json.dumps(e, ensure_ascii=False))
'"; }
# ¿hay un Tier 2 pendiente que mencione `$1`?
pending_for() { vb "grep -c '$1' /var/lib/arx/pending_tier2.json 2>/dev/null" | grep -qv '^0$'; }
# field <jsonline> <expresión python sobre e>
field() { python3 -c "import json,sys; e=json.loads(sys.argv[1]); print($2)" "$1" 2>/dev/null; }
has_incident() { incidents "$1" | grep -q "$2"; }

step "víctima limpia, usuario, claves, CA y base sellada con --enforce"
clean
vb "export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables python3 auditd >/dev/null 2>&1
  systemctl enable --now auditd >/dev/null 2>&1
  mkdir -p /tmp/arxsrc && cp -r $PWD/src $PWD/packaging /tmp/arxsrc/ && cd /tmp/arxsrc &&
  packaging/build-deb.sh '0.0.9~rc5+m4b' >/dev/null 2>&1 && dpkg -i ./dist/arx_all.deb >/dev/null 2>&1"
v arx --version >/dev/null 2>&1 || { echo "  [FAIL] Arx no instaló"; exit 1; }
vb 'set -e; mkdir -p /root/m4 /root/.ssh; cd /root/m4
  ssh-keygen -q -t ed25519 -N "" -f sellada; ssh-keygen -q -t ed25519 -N "" -f ca; ssh-keygen -q -t ed25519 -N "" -f ca2
  ssh-keygen -q -t ed25519 -N "" -f certkey
  ssh-keygen -q -s ca -I admin-laptop -n root,m4user certkey.pub
  useradd -m -s /bin/bash m4user; echo "m4user:arxlab-m4" | chpasswd
  install -d -o m4user -m 700 /home/m4user/.ssh
  install -o m4user -m 600 sellada.pub /home/m4user/.ssh/authorized_keys
  cat sellada.pub > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
  cp ca.pub /etc/ssh/m4-ca.pub
  printf "TrustedUserCAKeys /etc/ssh/m4-ca.pub\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n" > /etc/ssh/sshd_config.d/10-m4.conf
  printf "#!/bin/sh\necho arxlab-m4\n" > /tmp/m4askpass.sh; chmod +x /tmp/m4askpass.sh
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
  for i in 1 2 3; do ip addr add 10.9.9.$i/32 dev lo; done'
printf '%s\n' "en" "" "" "" "$PW" "$PW" "" "" "1" "" "core" "" "" "high" "block" | v arx setup >/dev/null 2>&1
vb 'arx recon >/dev/null; arx learn >/dev/null; arx learn >/dev/null; arx learn --seal >/dev/null'
v arx service install --enforce >/dev/null 2>&1
v systemctl is-active -q arx || { echo "  [FAIL] Arx no quedó en guardia"; exit 1; }
# el guardián fija el punto de partida del journal en su primer barrido: nada de lo anterior se ve, y el acceso de
# después sí (esto era el hueco de timing del lab de Q: sin esperar, el primer acceso se pierde)
wait_for 90 v test -s /var/lib/arx/journal-sshd.cursor || echo "  [WARN] sin cursor del journal tras 90 s"
vb "python3 -c '
import json
b = json.load(open(\"/var/lib/arx/baseline.json\"))
ca = (b.get(\"integrity_files\") or {}).get(\"/etc/ssh/m4-ca.pub\") or {}
print(\"  ssh_ca sellado:\", ca.get(\"g\"), \"· grupo en meta.integrity_groups:\", \"ssh_ca\" in (b[\"meta\"].get(\"integrity_groups\") or []))
'"
SSH="ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

step "1. la clave sellada de m4user desde un origen nuevo (10.9.9.1), sesión viva → incidente low login_known"
vb "nohup $SSH -b 10.9.9.1 -i /root/m4/sellada m4user@127.0.0.1 'sleep 150' >/dev/null 2>&1 &"
if wait_for "$SETTLE" has_incident "m4user@10.9.9.1" '"finding_kind": "login_known"'; then
  J=$(incidents "m4user@10.9.9.1" | grep '"finding_kind": "login_known"' | head -1)
  echo "  incidente: $(field "$J" "e['sev'], 'tier', e['tier'], e['detail']")"
  if [ "$(field "$J" "e['sev'], e['tier']")" = "low 0" ]; then pass "low, Tier 0, sin pendiente"; else fail "no es low/Tier 0"; fi
  field "$J" "e['target']['access']['fingerprint']" | grep -q '^SHA256:' && pass "lleva la huella de la clave" || fail "sin huella"
  SES=$(field "$J" "e['target'].get('ses')"); AUID=$(field "$J" "e['target'].get('auid')")
  REAL=$(vb 'for f in $(find /run/systemd/sessions -maxdepth 1 -type f -regex ".*/[0-9]+"); do grep -q "^REMOTE_HOST=10.9.9.1" $f && { l=$(grep ^LEADER= $f | cut -d= -f2); echo "$(basename $f) $(cat /proc/$l/loginuid)"; }; done')
  echo "  ses/auid del hallazgo: ${SES:-<ninguno>}/${AUID:-<ninguno>} · reales (logind+kernel): ${REAL:-<ninguna sesión>}"
  if [ -n "$SES" ] && [ "$SES $AUID" = "$REAL" ]; then pass "ses/auid del hallazgo = los reales"; else fail "ses/auid no coinciden"; fi
  if pending_for "10.9.9.1"; then fail "hay un Tier 2 pendiente por ese acceso"; else pass "ningún pendiente Tier 2 por ese acceso"; fi
else
  fail "ningún incidente login_known para m4user@10.9.9.1 en ${SETTLE} s"
  incidents "10.9.9.1" | head -3
fi

step "2. contraseña de m4user desde EL MISMO origen (10.9.9.1) → high nuevo, no se pierde detrás del low"
vb "SSH_ASKPASS=/tmp/m4askpass.sh SSH_ASKPASS_REQUIRE=force setsid $SSH -b 10.9.9.1 -o PreferredAuthentications=password -o PubkeyAuthentication=no m4user@127.0.0.1 'sleep 20' </dev/null >/dev/null 2>&1 &"
if wait_for "$SETTLE" has_incident "m4user@10.9.9.1" '"finding_kind": "login_users"'; then
  J=$(incidents "m4user@10.9.9.1" | grep '"finding_kind": "login_users"' | head -1)
  echo "  incidente: $(field "$J" "e['sev'], 'tier', e['tier'], e['detail']")"
  [ "$(field "$J" "e['sev'], e['tier']")" = "high 2" ] && pass "high, Tier 2, con «contraseña» en el detalle" || fail "no es high/Tier 2"
  field "$J" "e['detail']" | grep -qiE "password|contraseña" && pass "el detalle dice cómo entró" || fail "el detalle no dice cómo entró"
else
  fail "la contraseña desde el mismo origen no dio un incidente high"
fi

step "3. certificado de la CA sellada en ssh_ca (TrustedUserCAKeys), root desde 10.9.9.2 → low con la CA"
vb "nohup $SSH -b 10.9.9.2 -i /root/m4/certkey -o CertificateFile=/root/m4/certkey-cert.pub root@127.0.0.1 'sleep 60' >/dev/null 2>&1 &"
if wait_for "$SETTLE" has_incident "root@10.9.9.2" '"finding_kind": "login_known"'; then
  J=$(incidents "root@10.9.9.2" | grep '"finding_kind": "login_known"' | head -1)
  echo "  incidente: $(field "$J" "e['sev'], e['detail']")"
  field "$J" "e['target']['access']['cert']['id']" | grep -q '^admin-laptop$' && pass "certificado de una CA sellada = low (con su ID)" || fail "sin el ID del certificado"
else
  fail "el certificado de la CA sellada no dio login_known"
  incidents "10.9.9.2" | head -3
fi

step "4. una CA añadida a TrustedUserCAKeys después de sellar → integridad crit"
vb 'cat /root/m4/ca2.pub >> /etc/ssh/m4-ca.pub'
if wait_for "$SETTLE" has_incident "m4-ca.pub" '"sev": "crit"'; then
  J=$(incidents "m4-ca.pub" | head -1)
  echo "  incidente: $(field "$J" "e['sev'], e['detail'][:200]")"
  pass "CA añadida = crit"
else
  fail "una CA añadida después no dio un crit"
  incidents "m4-ca.pub" | head -3
fi

echo
[ "$FAILED" = 0 ] && echo "══ M4 REAL: low con huella y sesión, el peor acceso del mismo origen no se pierde, cert de CA sellada = low, CA nueva = crit ══" \
  || echo "══ M4 REAL: HAY FALLOS (ver [FAIL]) ══"
exit "$FAILED"
