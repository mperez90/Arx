#!/usr/bin/env bash
# 0.1.2 (apagado): el guardián se va rápido y limpio en cada apagado, con la autoprotección y sin ella.
#   bash lab/apagado-lab.sh                       # VM de Lima apgl-d13 (Debian 13); la crea si no existe
#   ARX_LAB_VM=otra ARX_LAB_REV=<commit> ARX_LAB_REBOOTS=20 ARX_LAB_STOPS=20 bash lab/apagado-lab.sh
# Lo que mide, con reinicios REALES de la VM (la mitad nada más quedar el sistema en marcha, con el primer barrido del
# guardián a medias; la otra mitad, más tarde):
#   · sin protección: cuánto tarda systemd en parar arx.service en cada apagado (de «Stopping» a «Stopped», en el diario
#     del arranque anterior) y en cada `systemctl stop`;
#   · con protección: lo mismo en cada apagado, sin un aviso de «alguien intentó parar Arx» por ninguno de ellos, y un
#     SIGTERM que no es un apagado (systemctl kill) sigue negado y anotado;
#   · con protección: una unidad con un nombre casi de apagado que choca con arx.service no lo para (lo anota), y un
#     reinicio de verdad cancelado al momento deja al guardián y al vigía otra vez en marcha, con su aviso.
# Necesita una VM SIN Arx instalado (la crea si no existe): instala el .deb de esta rama.
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-apgl-d13}
REV=${ARX_LAB_REV:-HEAD}
REBOOTS=${ARX_LAB_REBOOTS:-20}
STOPS=${ARX_LAB_STOPS:-20}
STOP_MAX_S=${ARX_LAB_STOP_MAX_S:-10}     # lo más que puede tardar systemd en parar arx.service
FAILED=0

step() { echo; echo "══ $1 ══"; }
pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAILED=1; }
check() { local d="$1"; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
v() { limactl shell "$VM" sudo "$@"; }
vsh() { limactl shell "$VM" sudo sh -c "$1"; }
# con plazo de reloj (si el Mac se duerme, no un bucle sin fin)
within() { local end=$((SECONDS + $1)); shift; while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 2; done; return 1; }
running() { vsh "systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'"; }
guard_pid() { v systemctl show -p MainPID --value arx; }

# lo que tardó la ÚLTIMA parada de arx.service en el arranque anterior (la del apagado), según su diario: «s», o «no»
# si no llegó a pararse limpia
stop_time() {
  vsh "journalctl -b -1 -u arx.service -o short-monotonic --no-pager 2>/dev/null" | awk '
    match($0, /^\[ *[0-9]+\.[0-9]+\]/) { ts = substr($0, RSTART + 1, RLENGTH - 2) + 0 }
    /Stopping arx\.service/ { t0 = ts; t1 = 0; bad = 0 }
    t0 && /arx\.service: State .*timed out|arx\.service: Killing|arx\.service: Failed with result/ { bad = 1 }
    /Stopped arx\.service|arx\.service: Deactivated successfully/ && t0 && !t1 { t1 = ts }
    END { if (!t0 || !t1 || bad) print "no"; else printf "%.1f\n", t1 - t0 }'
}
# los avisos de «alguien intentó parar Arx» (SIGTERM negado) en el registro
refused_count() { vsh "grep -c 'someone tried to stop Arx without an Arx account\|alguien intentó parar Arx sin una cuenta' /var/lib/arx/incidents.jsonl 2>/dev/null || true" | tail -1; }

TIMES=()
reboots() {   # $1: etiqueta
  local i s t early
  TIMES=()
  for i in $(seq "$REBOOTS"); do
    within 180 running || true
    early=$((i % 2))
    [ "$early" -eq 0 ] && sleep $((20 + RANDOM % 25))
    s=$SECONDS; limactl stop "$VM" >/dev/null 2>&1; s=$((SECONDS - s))
    limactl start "$VM" >/dev/null 2>&1 || { echo "la VM no volvió a arrancar"; exit 2; }
    within 180 running || true
    t=$(stop_time)
    TIMES+=("$t")
    echo "  $1 · apagado $i ($([ "$early" -eq 1 ] && echo 'nada más arrancar' || echo 'más tarde')): arx.service parado en ${t} s (la VM, ${s} s)"
  done
}
all_fast() {
  local t
  for t in "${TIMES[@]}"; do
    [ "$t" = "no" ] && return 1
    awk -v t="$t" -v m="$STOP_MAX_S" 'BEGIN { exit !(t <= m) }' || return 1
  done
}
summary() { printf '%s\n' "${TIMES[@]}" | awk '$1 != "no" { n++; s += $1; if ($1 > m) m = $1 } $1 == "no" { k++ }
  END { printf "  %d apagados · media %.1f s · máximo %.1f s · sin pararse: %d\n", n + k, n ? s / n : 0, m, k }'; }

step "VM $VM"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  limactl create --name "$VM" --tty=false --cpus 2 --memory 2 --disk 12 template://debian-13 >/dev/null 2>&1 \
    || { echo "no se pudo crear la VM"; exit 2; }
fi
limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1
within 180 running || true
if v dpkg-query -W -f='${Status}' arx 2>/dev/null | grep -q installed; then
  echo "ABORTO: Arx ya está instalado en $VM (este lab necesita una VM sin él)"; exit 2
fi
echo "núcleo $(v uname -r) · systemd $(v systemctl --version | head -1) · lsm: $(v cat /sys/kernel/security/lsm)"

step "instalación: el .deb de esta rama, setup, base y servicio"
vsh "rm -rf /build && mkdir -p /build"
git archive "$REV" src packaging | limactl shell "$VM" sudo tar -x -C /build
vsh "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -qq update >/dev/null 2>&1; \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nftables iproute2 python3 >/dev/null 2>&1; \
     cd /build && packaging/build-deb.sh 2>&1 | tail -1 && \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y ./dist/arx_all.deb >/dev/null 2>&1"
check "el paquete instala arx" vsh "dpkg-query -W -f='\${Status}' arx | grep -q 'install ok installed'"
printf '{"lang": "en", "admin_name": "labadmin", "admin_key": "una clave larga del laboratorio", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high"}\n' \
  | limactl shell "$VM" sudo sh -c 'umask 077; cat > /root/answers.json'
v arx setup --answers /root/answers.json >/dev/null 2>&1
v rm -f /root/answers.json
v arx recon >/dev/null 2>&1; v arx learn >/dev/null 2>&1; v arx learn --seal 2>&1 | tail -1
v arx service install </dev/null 2>&1 | tail -1
check "arx.service activo" within 60 v systemctl is-active -q arx

step "A · sin protección: $REBOOTS apagados"
reboots "sin protección"
summary
check "arx.service, parado en ≤ $STOP_MAX_S s en cada apagado" all_fast

step "A2 · sin protección: $STOPS veces systemctl stop (a veces con el guardián arrancando)"
TIMES=()
for i in $(seq "$STOPS"); do
  # cada parada, con el guardián en marcha (reset-failed: tantos arranques seguidos no los frena StartLimitBurst)
  v systemctl reset-failed arx >/dev/null 2>&1; v systemctl start arx
  within 60 v systemctl is-active -q arx || { TIMES+=("no"); continue; }
  sleep $((RANDOM % 15))
  s=$(v python3 -c 'import subprocess, time; t = time.monotonic(); r = subprocess.run(["systemctl", "stop", "arx"])
print("%.1f" % (time.monotonic() - t) if r.returncode == 0 else "no")')
  TIMES+=("${s:-no}")
done
v systemctl reset-failed arx >/dev/null 2>&1; v systemctl start arx
echo "  systemctl stop: ${TIMES[*]}"
check "cada systemctl stop, en ≤ $STOP_MAX_S s" all_fast

step "B · con protección: $REBOOTS apagados"
v arx protect on </dev/null 2>&1 | tail -1
check "la protección, puesta (systemctl stop se niega)" bash -c "! limactl shell $VM sudo systemctl stop arx 2>/dev/null"
R0=$(refused_count)
reboots "con protección"
summary
check "arx.service, parado en ≤ $STOP_MAX_S s en cada apagado con la protección puesta" all_fast
R1=$(refused_count)
check "ningún apagado se tomó por un intento de pararlo (avisos: ${R0:-0} → ${R1:-0})" test "${R1:-0}" = "${R0:-0}"

step "C · con protección: un SIGTERM que no es un apagado sigue negado"
P=$(guard_pid)
sleep 20   # el guardián, ya en su bucle
v systemctl kill -s TERM --kill-whom=main arx
sleep 5
check "systemctl kill -s TERM: el mismo proceso sigue (pid $P)" test "$(guard_pid)" = "$P"
noted() { [ "$(refused_count)" -gt "${R1:-0}" ]; }
check "y queda anotado" within 30 noted

step "D · con protección: solo un apagado de verdad lo para, y uno cancelado lo vuelve a poner en marcha"
gate_shutdown() { v python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
print(bool((selfprotect.ask_gate({'op': 'status'}) or {}).get('shutdown')))"; }
# D1: una unidad con un nombre casi de apagado y Conflicts=arx.service
P=$(guard_pid)
R2=$(refused_count)
vsh "printf '[Unit]\nConflicts=arx.service\n[Service]\nType=oneshot\nExecStart=/bin/sleep 600\n' \
  > /etc/systemd/system/reboot.target-x.service; systemctl daemon-reload; systemctl start --no-block reboot.target-x.service"
sleep 15
check "reboot.target-x.service con Conflicts=arx.service: el guardián sigue (pid $P)" test "$(guard_pid)" = "$P"
noted2() { [ "$(refused_count)" -gt "${R2:-0}" ]; }
check "y lo anota" within 30 noted2
check "el gate no da a systemd poder sobre Arx" test "$(gate_shutdown)" = "False"
vsh "systemctl stop reboot.target-x.service; rm -f /etc/systemd/system/reboot.target-x.service; systemctl daemon-reload; \
  systemctl cancel" >/dev/null 2>&1
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
within 60 v systemctl is-active -q arx || true
sleep 20   # el guardián, ya en su bucle
# D2: un reinicio de verdad que se cancela al momento. Lo lanza una unidad sin dependencias por defecto (sigue viva
# aunque se paren las sesiones) y deja lo que ve en /var/lib; el lab lo lee tras reiniciar la VM (el agente de Lima no
# vuelve a conectar en ese mismo arranque)
P=$(guard_pid)
limactl shell "$VM" sudo tee /var/lib/arxlab-cancel.sh >/dev/null <<'SH'
#!/bin/sh
systemctl start --no-block reboot.target
sleep 1
systemctl cancel
sleep 60
{
  systemctl is-active arx
  systemctl show -p MainPID --value arx
  systemctl is-active arx-dnsearly
  python3 -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
print(bool((selfprotect.ask_gate({"op": "status"}) or {}).get("shutdown")))'
} > /var/lib/arxlab-cancel.txt
sync
SH
vsh "chmod 755 /var/lib/arxlab-cancel.sh; rm -f /var/lib/arxlab-cancel.txt; \
  systemd-run --unit=arxlab-cancel -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-cancel.sh" >/dev/null 2>&1
sleep 75
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
CANCEL=$(vsh "cat /var/lib/arxlab-cancel.txt 2>/dev/null" | tr '\n' ' ')
echo "  tras el reinicio cancelado: arx, su pid, el vigía y el permiso de systemd en el gate: $CANCEL (antes, pid $P)"
back() { set -- $CANCEL; [ "${1:-}" = active ] && [ "${2:-0}" != 0 ] && [ "${3:-}" = active ]; }
check "el guardián y el vigía, otra vez en marcha" back
cancelled() { vsh "grep -q 'a shutdown started and was cancelled\|un apagado empezó y se canceló' /var/lib/arx/incidents.jsonl"; }
check "y queda el aviso alto del apagado cancelado" within 60 cancelled
gate_off() { set -- $CANCEL; [ "${4:-}" = False ]; }
check "el gate ya no da a systemd poder sobre Arx" gate_off

limactl stop "$VM" >/dev/null 2>&1
echo
if [ "$FAILED" -eq 0 ]; then echo "LAB APAGADO: OK"; else echo "LAB APAGADO: FALLOS"; fi
exit "$FAILED"
