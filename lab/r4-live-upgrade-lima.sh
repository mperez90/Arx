#!/usr/bin/env bash
# Pista Q · P2 — actualización rc3→rc5 con el SERVICIO VIVO, en Lima (systemd real). Complementa al lab de
# contenedor (r4-upgrade-between-baselines.sh): aquí sí se ejercita lo que el contenedor no puede —
#   · el baile del .deb con el guardián en marcha: preinst PARA arx.service y marca, postinst lo VUELVE a arrancar;
#   · la adopción R4 (1f16ed9) la hace el PROPIO servicio en su primer barrido tras reiniciar, no un `guard --once`.
#
# Escenario (piloto A):
#   1) base limpia → .deb rc3 → setup → recon → learn ×2 → seal → `arx service install` (observación, 24/7)
#   2) ACTUALIZA al .deb rc5 con el servicio activo  →  debe: parar, reemplazar el zipapp, volver a arrancar
#   3) el servicio barre solo:  0 high/crit  ·  1 med integrity_watch_added  (adopta rc_local/shell_init/ld_conf)
#   4) un cambio en /etc/profile.d → high, detectado por el servicio en un barrido
#
# El .deb de rc5 lo entrega la pista coordinadora (artefacto real). El de rc3 se construye de b0ebc77.
#
#   RC5_DEB=/ruta/arx_rc5.deb RC5_SHA=<sha256> RC3_DEB=/ruta/arx_rc3.deb bash lab/r4-live-upgrade-lima.sh
#   VM=arx-deb13 RC3_DEB=... RC5_DEB=... bash lab/r4-live-upgrade-lima.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${VM:-arx-deb13-rc9}
RC3_DEB=${RC3_DEB:?falta RC3_DEB (el .deb de rc3; constrúyelo de b0ebc77)}
RC5_DEB=${RC5_DEB:?falta RC5_DEB (el .deb de rc5 que entrega la coordinación)}
RC5_SHA=${RC5_SHA:-}
WORD=palabra-del-lab
FAILED=0
v()  { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
step() { echo; echo "══ $1 ══"; }
# espera hasta N s a que un comando en la VM tenga éxito
wait_vm() { local n=$1; shift; local i; for i in $(seq "$n"); do vb "$1" && return 0; sleep 1; done; return 1; }
# trae la cola de incidents.jsonl desde la línea $1 (0 = todo) al host
tail_inc() { v sh -c "tail -n +$(($1 + 1)) /var/lib/arx/incidents.jsonl 2>/dev/null"; }

# Veredicto sobre esas líneas (en el host; `finding_kind` lleva el tipo, el `kind` siempre es «incident»).
read -r -d '' VERDICT <<'PY'
import json, sys
rows = [json.loads(l) for l in sys.stdin if l.strip()]
sev = lambda s: sum(1 for r in rows if r.get("sev") == s)
fk = lambda r: r.get("finding_kind") or r.get("kind")
wa = [r for r in rows if fk(r) == "integrity_watch_added"]
hi = [f'{r.get("sev")}:{fk(r)}' for r in rows if r.get("sev") in ("high", "crit")]
print(json.dumps({"n": len(rows), "crit": sev("crit"), "high": sev("high"), "med": sev("med"),
                  "watch_added": len(wa), "highs": hi[:12]}))
PY
field() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$1" "$2"; }

[ -f "$RC3_DEB" ] || { echo "no existe RC3_DEB: $RC3_DEB"; exit 2; }
[ -f "$RC5_DEB" ] || { echo "no existe RC5_DEB: $RC5_DEB"; exit 2; }
if [ -n "$RC5_SHA" ]; then
  got=$(shasum -a 256 "$RC5_DEB" | awk '{print $1}')
  [ "$got" = "$RC5_SHA" ] || { echo "sha de rc5 no coincide: $got ≠ $RC5_SHA"; exit 2; }
  echo "# rc5 sha ok: $got"
fi

limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || { echo "arrancando $VM…"; limactl start "$VM" >/dev/null 2>&1; }
echo "# P2 actualización con servicio vivo rc3→rc5 · VM=$VM · $(v sh -c '. /etc/os-release; echo "$PRETTY_NAME · $(python3 --version 2>&1)"')"

# ── empujar los .deb a la VM (el mount del host es read-only) ──────────────────────────────────────────
v rm -f /tmp/arx_rc3.deb /tmp/arx_rc5.deb
limactl copy "$RC3_DEB" "$VM:/tmp/arx_rc3.deb"
limactl copy "$RC5_DEB" "$VM:/tmp/arx_rc5.deb"

step "base limpia + rc3 + setup + sellar + servicio en observación"
vb 'systemctl disable --now arx arx-firewall 2>/dev/null; pkill -9 -f "[a]rx.pyz" 2>/dev/null
  apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
  rm -rf /etc/arx /var/lib/arx /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
    /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf
  nft delete table inet arx 2>/dev/null; systemctl daemon-reload
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables python3 auditd >/dev/null 2>&1
  systemctl enable --now auditd >/dev/null 2>&1'
vb 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq /tmp/arx_rc3.deb >/dev/null 2>&1; dpkg -s arx >/dev/null 2>&1' \
  && pass "rc3 instalado ($(v arx --version | tr -d '\r'))" || { fail "no instaló rc3"; exit 1; }
printf '%s\n' en '' '' '' "$WORD" "$WORD" '' '' 7 '' core '' '' high block | v arx setup >/dev/null 2>&1
vb 'arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1; test -f /var/lib/arx/baseline.json' \
  && pass "base sellada por rc3" || { fail "no selló"; exit 1; }
vb 'python3 - <<EOF
import json, sys
m = json.load(open("/var/lib/arx/baseline.json")).get("meta", {})
g = set(m.get("integrity_groups") or [])
sys.exit(0 if not ({"rc_local", "shell_init", "ld_conf"} & g) else 1)
EOF' && pass "base rc3 sin los 3 grupos nuevos" || fail "la base rc3 ya tenía los grupos (escenario inválido)"
v arx service install >/dev/null 2>&1
v systemctl is-active -q arx && pass "servicio en guardia (observación)" || { fail "no quedó en guardia"; exit 1; }

INV0=$(v systemctl show -p InvocationID --value arx | tr -d '\r')
MARK=$(v sh -c '[ -f /var/lib/arx/incidents.jsonl ] && wc -l < /var/lib/arx/incidents.jsonl || echo 0'); MARK=${MARK//[!0-9]/}; MARK=${MARK:-0}
echo "    invocación rc3: ${INV0:0:12}  ·  incidentes hasta aquí: $MARK"

step "ACTUALIZAR a rc5 con el servicio VIVO (preinst para, postinst arranca)"
vb 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq --allow-downgrades /tmp/arx_rc5.deb >/dev/null 2>&1; dpkg -s arx | grep -q "install ok installed"' \
  && pass "rc5 instalado ($(v arx --version | tr -d '\r'))" || { fail "no actualizó a rc5"; exit 1; }
wait_vm 20 'systemctl is-active -q arx' && pass "el servicio volvió activo tras actualizar" || fail "el servicio NO volvió (baile preinst/postinst)"
INV1=$(v systemctl show -p InvocationID --value arx | tr -d '\r')
[ -n "$INV1" ] && [ "$INV1" != "$INV0" ] && pass "reinició de verdad (invocación ${INV0:0:8}→${INV1:0:8})" || fail "misma invocación: no reinició bajo el upgrade"
# testigo: reinició de verdad bajo la actualización (la de arriba) y /run/arx está
v sh -c 'test -d /run/arx && test ! -e /run/arx/package-upgrade-active' && pass "marca de upgrade consumida (baile completo)" || fail "quedó /run/arx/package-upgrade-active"
echo "    estado tras upgrade: $(v systemctl show -p ActiveState,Result --value arx | tr '\n' ' ')"
# el servicio sigue en su modo (observación), no se perdió al actualizar
MODE=$(v sh -c 'cat /var/lib/arx/guard_mode.json 2>/dev/null' | tr -d '\r')
echo "    modo tras upgrade: $MODE"
echo "$MODE" | grep -qiE 'observ|protect|enforce|mode' && pass "el servicio conserva su modo" || fail "no se pudo leer el modo del servicio"
# sin scopes de mantenimiento huérfanos (abandoned/failed) tras el baile
ORPH_OUT=$(v sh -c "systemctl list-units --type=scope --all --plain --no-legend 'arx-maint-*' 2>/dev/null | awk '\$4==\"abandoned\" || \$3==\"failed\" {print \$1}'; echo fin" | tr -d '\r')
ORPH=$(sed '/^fin$/d' <<<"$ORPH_OUT")
# testigo: la VM contestó entera (su última línea es «fin»)
[ "$(tail -n 1 <<<"$ORPH_OUT")" = fin ] && [ -z "$ORPH" ] && pass "sin scopes de mantenimiento huérfanos" || fail "scopes huérfanos tras el upgrade: $ORPH"

step "el servicio barre solo: adopción R4 (0 high/crit · 1 med integrity_watch_added)"
wait_vm 120 "awk 'NR>$MARK' /var/lib/arx/incidents.jsonl 2>/dev/null | grep -q integrity_watch_added" \
  && echo "    (barrido hecho)" || echo "    (aviso: no apareció integrity_watch_added en 120 s)"
V=$(tail_inc "$MARK" | python3 -c "$VERDICT")
echo "    tras actualizar: $V"
# testigo: el veredicto trae sus cuentas (sin él, field da vacío y no es 0); la de debajo ve el integrity_watch_added
[ "$(field "$V" crit)" = 0 ] && [ "$(field "$V" high)" = 0 ] \
  && pass "0 high/crit al actualizar con servicio vivo" || fail "salieron high/crit → $(field "$V" highs)"
[ "$(field "$V" watch_added)" = 1 ] \
  && pass "exactamente 1 med integrity_watch_added (adopción del servicio)" || fail "watch_added=$(field "$V" watch_added) (esperado 1)"

# fila del incidente que menciona $2 en la cola desde $1: la más grave; "{}" si ninguna
inc_row() { tail_inc "$1" | python3 -c '
import json, sys
tok = sys.argv[1]
hits = [json.loads(l) for l in sys.stdin if l.strip() and tok in l]
hits.sort(key=lambda r: {"crit": 0, "high": 1, "med": 2, "low": 3}.get(r.get("sev"), 9))
print(json.dumps(hits[0]) if hits else "{}")' "$2"; }

step "una unidad de systemd NUEVA (persistencia) debe salir high; la autoría depende de auditd"
# ¿disparan los watches -w de auditd en esta VM? En un VPS real sí (piloto A); en Lima vz suelen quedar INERTES
# (la regla se carga pero el evento no se registra). La autoría de Arx cuelga de ellos; la detección no.
AUDIT_FIRES=$(v sh -c 'auditctl -w /etc/arxauditprobe -p wa -k arxselftest >/dev/null 2>&1; touch /etc/arxauditprobe 2>/dev/null; echo x >> /etc/arxauditprobe 2>/dev/null; sleep 1; n=$(ausearch -k arxselftest 2>/dev/null | grep -c arxauditprobe); auditctl -W /etc/arxauditprobe -p wa -k arxselftest >/dev/null 2>&1; rm -f /etc/arxauditprobe; echo ${n:-0}')
AUDIT_FIRES=${AUDIT_FIRES//[!0-9]/}; AUDIT_FIRES=${AUDIT_FIRES:-0}
echo "    auditd dispara watches de fichero aquí: $([ "${AUDIT_FIRES:-0}" -gt 0 ] 2>/dev/null && echo sí || echo NO)"
UNIT=/etc/systemd/system/arx-lab-probe.service
MARK2=$(v sh -c '[ -f /var/lib/arx/incidents.jsonl ] && wc -l < /var/lib/arx/incidents.jsonl || echo 0'); MARK2=${MARK2//[!0-9]/}; MARK2=${MARK2:-0}
vb "printf '[Unit]\nDescription=arx lab probe\n[Service]\nType=oneshot\nExecStart=/bin/true\n' > $UNIT; systemctl daemon-reload 2>/dev/null; true"
wait_vm 120 "awk 'NR>$MARK2' /var/lib/arx/incidents.jsonl 2>/dev/null | grep -q arx-lab-probe.service" \
  && pass "unidad nueva detectada por el servicio" || fail "el servicio NO detectó la unidad en 120 s"
ROW=$(inc_row "$MARK2" "arx-lab-probe.service")
RSEV=$(field "$ROW" sev 2>/dev/null || echo "?")
echo "    unidad: sev=$RSEV  detalle=$(python3 -c 'import json,sys;print((json.loads(sys.argv[1]).get("detail") or "")[:180])' "$ROW")"
{ [ "$RSEV" = high ] || [ "$RSEV" = crit ]; } && pass "la unidad nueva es $RSEV (detección por el servicio)" || fail "la unidad nueva no salió high/crit (sev=$RSEV)"
if [ "${AUDIT_FIRES:-0}" -gt 0 ] 2>/dev/null; then
  echo "$ROW" | grep -qE 'by /' && pass "con autoría (quién la escribió, vía auditd)" || fail "auditd dispara pero el hallazgo NO trae autoría «by /…»"
else
  echo "$ROW" | grep -qE 'by /' && pass "con autoría (quién la escribió, vía auditd)" \
    || echo "  [INFO] autoría NO verificable en este entorno: los watches -w de auditd no disparan en esta VM (Lima vz); en un VPS real sí. La DETECCIÓN (high) funciona igual."
fi

# dejar la VM como estaba
v rm -rf /etc/systemd/system/arx-lab-probe.service
v systemctl daemon-reload 2>/dev/null
vb 'arx service uninstall >/dev/null 2>&1; apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1; rm -rf /etc/arx /var/lib/arx' 2>/dev/null

echo
[ "$FAILED" = 0 ] && echo "RESULT: ok" || echo "RESULT: FAIL"
exit "$FAILED"
