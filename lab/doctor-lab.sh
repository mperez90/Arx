#!/usr/bin/env bash
# M6 · `arx doctor` contra un host de verdad: sano = todo ✓ (o ⚠ explicados), y cada avería real, ✗/⚠ en SU comprobación y con
# un arreglo. Cruza con las averías de lab/chaos-lab.sh (auditd parado, dpkg bloqueado, modelo caído, webhook caído,
# salto de reloj, disco lleno) y añade las propias de doctor (reglas de auditd borradas, servicio parado, tabla de nft
# borrada, slice de mantenimiento ausente, un fichero de Arx alterado). Cada avería se aplica y se revierte.
# Requiere Arx instalado y en guardia con --enforce (p. ej. tras chaos-lab.sh o exec-lab.sh).
#   ARX_LIMA_VICTIM=arx-victim bash lab/doctor-lab.sh
set -uo pipefail
VM=${ARX_LIMA_VICTIM:-arx-victim}
SETTLE=${DOCTOR_SETTLE:-40}   # un barrido de 30 s y un poco más
FAILED=0
JSON=$(mktemp)
# Si el lab se interrumpe a mitad de una avería, la VM no se queda rota: se reponen servicios, configuración y ficheros.
restore() {
  limactl shell "$VM" sudo bash -c 'systemctl start auditd arx 2>/dev/null; rm -f /var/tmp/doctor-fill
    [ -f /root/config.json.lab ] && cp /root/config.json.lab /etc/arx/config.json
    [ -f /root/arx.1.gz.lab ] && cp /root/arx.1.gz.lab /usr/share/man/man1/arx.1.gz && rm -f /root/arx.1.gz.lab
    [ -f /root/arx-maintenance.slice.lab ] && mv /root/arx-maintenance.slice.lab /etc/systemd/system/arx-maintenance.slice && systemctl daemon-reload
    timedatectl set-ntp true 2>/dev/null; true' >/dev/null 2>&1
}
trap 'rm -f "$JSON"; restore' EXIT

v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
step() { echo; echo "══ $1 ══"; }
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }

# Ejecuta `arx doctor --json` en la VM y deja el resultado en $JSON; imprime el código de salida.
doctor() { v arx doctor --json "$@" > "$JSON" 2>/dev/null; echo $?; }
# estado de una comprobación y si trae arreglo: «status fix_ok»
field() {
  python3 - "$JSON" "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
c = next(c for c in data["checks"] if c["id"] == sys.argv[2])
print(c["status"], "yes" if c["fix"] else "no")
PY
}
detail() { python3 -c "import json,sys; d=json.load(open('$JSON')); print(next(c for c in d['checks'] if c['id']=='$1')['detail'][:140])"; }

# expect <avería> <comprobación> «ok|warn|fail ...» [opciones de doctor]: la comprobación sale con uno de esos estados y,
# si no es ok, con arreglo.
expect() {
  local name="$1" check="$2" allowed="$3"; shift 3
  local code st fx
  code=$(doctor "$@")
  read -r st fx < <(field "$check")
  if [[ " $allowed " == *" $st "* ]] && { [ "$st" = ok ] || [ "$fx" = yes ]; }; then
    pass "${name} · «${check}» = ${st} (exit ${code}) · $(detail "$check")"
  else
    fail "${name} · «${check}» = ${st}, arreglo: ${fx} (esperado: ${allowed}) · $(detail "$check")"
  fi
}

v systemctl is-active -q arx || { echo "Arx no está activo en $VM" >&2; exit 2; }
echo "# arx doctor en $VM · $(v sh -c '. /etc/os-release; echo "$PRETTY_NAME · $(python3 --version)"')"

step "host sano: todo ✓ o ⚠ explicados, ningún ✗"
for i in $(seq 40); do
  v python3 -c "import json,sys; sys.exit(0 if json.load(open('/var/lib/arx/watch.json')).get('at') else 1)" 2>/dev/null && break; sleep 3
done
CODE=$(doctor)
python3 - "$JSON" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for c in d["checks"]:
    print(f"  {({'ok': '✓', 'warn': '⚠', 'fail': '✗'})[c['status']]} {c['id']:<12} {c['detail'][:130]}")
    if c["fix"]:
        print(f"      arreglo: {c['fix'][:130]}")
print("  resumen:", d["summary"])
PY
if [ "$CODE" -le 1 ]; then pass "sano · ningún ✗ (exit $CODE)"; else fail "sano · hay ✗ (exit $CODE)"; fi
[ "$(python3 -c "import json; print(len(json.load(open('$JSON'))['checks']))")" = 12 ] && pass "sano · las 12 comprobaciones" || fail "sano · faltan comprobaciones"

step "auditd parado"
v systemctl stop auditd; sleep 3
expect "auditd parado" auditd "fail"
v systemctl start auditd >/dev/null 2>&1; sleep 3

step "reglas de auditd borradas (auditd sigue corriendo)"
v auditctl -D >/dev/null 2>&1
expect "reglas borradas" auditd "fail"
v systemctl restart arx; sleep "$SETTLE"
# ok; o ⚠ solo si un lab anterior dejó un señuelo borrado (files-lab): esa ⚠ es correcta, las reglas sí están
gone_canary_only() { detail auditd | grep -q "canary file(s) are gone"; }
doctor >/dev/null; if gone_canary_only; then expect "reglas repuestas por el guardián" auditd "ok warn"
else expect "reglas repuestas por el guardián" auditd "ok"; fi

step "servicio de Arx parado"
v systemctl stop arx; sleep 3
expect "servicio parado" service "fail"
v systemctl start arx; sleep "$SETTLE"
expect "servicio de vuelta" service "ok"

step "tabla de nftables de Arx borrada (se repone en un barrido)"
v nft delete table inet arx >/dev/null 2>&1
expect "tabla borrada" host "fail"
sleep "$SETTLE"
expect "tabla repuesta" host "ok warn"

step "tabla de nftables de Arx VACÍA (existe, pero sin sets: ni ok4 ni watched2)"
v bash -c 'nft delete table inet arx; nft add table inet arx' >/dev/null 2>&1
expect "tabla vaciada" host "fail"
v systemctl restart arx; sleep "$SETTLE"
expect "tabla reconstruida" host "ok warn"

step "slice de mantenimiento ausente"
SLICE=/etc/systemd/system/arx-maintenance.slice
if v test -f "$SLICE"; then
  vb "mv $SLICE /root/arx-maintenance.slice.lab && systemctl daemon-reload"
  expect "slice ausente" maintenance "fail"
  vb "mv /root/arx-maintenance.slice.lab $SLICE && systemctl daemon-reload"
  expect "slice repuesto" maintenance "ok"
else
  echo "  [SKIP] el slice no está en $SLICE en esta VM"
fi

step "dpkg bloqueado (cerrojo retenido como lo hace dpkg: fcntl)"
vb 'nohup python3 -c "
import fcntl, os, time
fd = os.open(\"/var/lib/dpkg/lock-frontend\", os.O_RDWR)
fcntl.lockf(fd, fcntl.LOCK_EX)
time.sleep(25)" >/dev/null 2>&1 &'
sleep 3
expect "dpkg bloqueado" maintenance "warn"
sleep 25

step "modelo caído (endpoint inalcanzable), con --model"
vb 'cp /etc/arx/config.json /root/config.json.lab; python3 -c "
import json
p = \"/etc/arx/config.json\"; c = json.load(open(p))
c[\"providers\"] = {\"local\": \"x\"}; c[\"fallback_order\"] = [\"local\"]; c[\"local_url\"] = \"http://127.0.0.1:1/v1/chat/completions\"
json.dump(c, open(p, \"w\"))"'
expect "modelo caído" model "fail" --model
vb 'cp /root/config.json.lab /etc/arx/config.json'

step "receptor de webhooks caído, con --send-test"
vb 'python3 -c "
import json
p = \"/etc/arx/config.json\"; c = json.load(open(p))
c.setdefault(\"notify\", {})[\"webhook_url\"] = \"http://127.0.0.1:1/hook\"
json.dump(c, open(p, \"w\"))"'
expect "webhook caído" alerts "warn" --send-test
vb 'cp /root/config.json.lab /etc/arx/config.json'

step "un fichero de Arx alterado (la página de manual del paquete)"
MAN=/usr/share/man/man1/arx.1.gz
if v test -f "$MAN"; then
  vb "cp $MAN /root/arx.1.gz.lab && printf x >> $MAN"
  sleep 1
  expect "fichero alterado" self "fail"
  vb "cp /root/arx.1.gz.lab $MAN && rm /root/arx.1.gz.lab"
  expect "fichero restaurado" self "ok"
else
  echo "  [SKIP] no está $MAN en esta VM"
fi

step "salto de reloj (+2 h): el reloj o el barrido lo delatan"
vb 'timedatectl set-ntp false 2>/dev/null; date -s "+2 hours" >/dev/null 2>&1'
sleep 3
CODE=$(doctor)
read -r SV _ < <(field service); read -r HO _ < <(field host)
if [ "$SV" != ok ] || [ "$HO" != ok ]; then pass "salto de reloj · doctor lo ve (service=$SV, host=$HO, exit $CODE)"; else fail "salto de reloj · doctor lo ve todo ✓"; fi
vb 'date -s "-2 hours" >/dev/null 2>&1; timedatectl set-ntp true 2>/dev/null'
sleep "$SETTLE"

step "disco de estado casi lleno"
if vb 'avail=$(df --output=avail -k / | tail -1); [ "$avail" -gt 300000 ]'; then
  vb 'fallocate -l $(($(df --output=avail -k / | tail -1)*1024 - 20*1024*1024)) /var/tmp/doctor-fill 2>/dev/null'
  expect "disco casi lleno" host "fail"
  vb 'rm -f /var/tmp/doctor-fill'
  expect "disco liberado" host "ok warn"
else
  echo "  [SKIP] poco espacio libre para un relleno seguro"
fi

step "después de todo, la VM vuelve a estar sana"
sleep "$SETTLE"
CODE=$(doctor)
if [ "$CODE" -le 1 ]; then pass "sano otra vez · ningún ✗ (exit $CODE)"; else fail "sigue habiendo ✗ (exit $CODE)"; fi

echo
[ "$FAILED" = 0 ] && echo "RESULT: ok" || echo "RESULT: FAIL"
exit "$FAILED"
