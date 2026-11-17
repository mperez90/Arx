#!/usr/bin/env bash
# Pista Q · Verificación de M5 (v0.0.9.1): eventos en lugar de sondeo. Mide los DOS criterios del plan (§2):
#
#   (1) LATENCIA de detección de un cambio de configuración ≤ 5 s
#       — un fichero nuevo en una ruta vigilada (cron.d, una unidad de systemd) debe salir en incidents.jsonl
#         en ≤ 5 s. Hoy, por sondeo cada 30 s, tarda hasta un barrido: esta prueba FALLA hasta que M5 esté.
#   (2) CPU en REPOSO < 0,3 %
#       — con el host quieto, Arx por eventos debe gastar menos que sondeando (idle-budget pedía < 0,5 %).
#
# DISEÑO + SCRIPT: requiere M5 implementado (arx.modules.events: inotify en las rutas de integridad, señales de
# systemd por D-Bus, vigilancia de dpkg; el barrido queda como red de seguridad). La vigilancia de dpkg la cubre
# maintenance-lab; aquí se miden las dos vías rápidas (inotify + systemd) y el reposo. No es un ataque: solo mira
# y crea dos ficheros señuelo que limpia al salir.
#
#   ARX_LIMA_VICTIM=arx-victim bash lab/m5-latency-lab.sh
#   ARX_LIMA_VICTIM=arx-victim IDLE_MIN=20 BUDGET_S=5 MAX_CPU_PCT=0.3 bash lab/m5-latency-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-arx-victim}
BUDGET_S=${BUDGET_S:-5}            # presupuesto de latencia
POLL_S=${POLL_S:-30}              # cadencia del sondeo actual (contexto: la latencia sin M5 ronda esto)
IDLE_MIN=${IDLE_MIN:-20}
SETTLE_MIN=${SETTLE_MIN:-5}
MAX_CPU_PCT=${MAX_CPU_PCT:-0.3}
FAILED=0
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
step() { echo; echo "══ $1 ══"; }
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }

v systemctl is-active -q arx || { echo "Arx no está activo en $VM: instálalo antes (p. ej. con exec-lab)" >&2; exit 2; }
echo "# M5 en $VM · presupuesto ${BUDGET_S}s · $(v sh -c '. /etc/os-release; echo "$PRETTY_NAME · $(python3 --version)"')"

# ── Latencia: crea un fichero en una ruta vigilada y mide hasta que su incidente aparece ───────────────
# La medida vive en la VM (un solo login SSH): crear el señuelo, sondear incidents.jsonl y cronometrar, todo
# dentro de un proceso, para no contar la latencia de red de Lima en el presupuesto.
latency_probe() {
  local path="$1" setup="$2"       # $setup: orden extra tras crear (p. ej. daemon-reload); "" si ninguna
  v python3 - "$path" "$setup" "$BUDGET_S" "$POLL_S" <<'PY'
import json, os, subprocess, sys, time
path, setup, budget, poll = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
inc = "/var/lib/arx/incidents.jsonl"
def lines():
    try:
        with open(inc, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []
mark = len(lines())
t0 = time.monotonic()
with open(path, "w") as f:                         # el cambio vigilado
    f.write("# arx m5 latency probe\n")
    if path.endswith(".service"):
        f.write("[Unit]\nDescription=arx m5 probe\n[Service]\nType=oneshot\nExecStart=/bin/true\n")
if setup:
    subprocess.run(setup.split(), capture_output=True)
seen = None
# tope de espera = 2x el sondeo + margen: así, sin M5, se ve la latencia ~30 s (FAIL) en vez de colgarse
deadline = t0 + max(budget, poll) * 2 + 5
while time.monotonic() < deadline:
    new = lines()[mark:]
    for ln in new:
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        blob = json.dumps(row)
        if os.path.basename(path) in blob or path in blob:
            seen = time.monotonic() - t0
            break
    if seen is not None:
        break
    time.sleep(0.25)
print(json.dumps({"path": path, "latency_s": seen}))
PY
}

cleanup() {
  v rm -f /etc/cron.d/arx-m5-probe /etc/systemd/system/arx-m5-probe.service >/dev/null 2>&1
  v systemctl daemon-reload >/dev/null 2>&1
}
trap cleanup EXIT

step "Latencia · inotify en una ruta vigilada (/etc/cron.d)"
R1=$(latency_probe /etc/cron.d/arx-m5-probe "")
L1=$(python3 -c 'import json,sys; v=json.loads(sys.argv[1])["latency_s"]; print("none" if v is None else f"{v:.2f}")' "$R1")
echo "  latencia cron.d: ${L1}s"
if [ "$L1" != "none" ] && python3 -c "import sys; sys.exit(0 if float('$L1')<=$BUDGET_S else 1)"; then
  pass "cambio en cron.d detectado en ≤ ${BUDGET_S}s"
else
  fail "cron.d: ${L1}s > ${BUDGET_S}s (sin M5, ronda ${POLL_S}s)"
fi

step "Latencia · señal de systemd por D-Bus (unidad nueva)"
R2=$(latency_probe /etc/systemd/system/arx-m5-probe.service "systemctl daemon-reload")
L2=$(python3 -c 'import json,sys; v=json.loads(sys.argv[1])["latency_s"]; print("none" if v is None else f"{v:.2f}")' "$R2")
echo "  latencia unidad: ${L2}s"
if [ "$L2" != "none" ] && python3 -c "import sys; sys.exit(0 if float('$L2')<=$BUDGET_S else 1)"; then
  pass "unidad nueva detectada en ≤ ${BUDGET_S}s"
else
  fail "unidad: ${L2}s > ${BUDGET_S}s (sin M5, ronda ${POLL_S}s)"
fi

# ── CPU en reposo < 0,3 %: ventana quieta, CPU acumulada de arx.service + slice de mantenimiento ───────
step "CPU en reposo (ventana ${IDLE_MIN} min, asentamiento ${SETTLE_MIN} min) < ${MAX_CPU_PCT} %"
cpu_sample() {
  v python3 - <<'PY'
import json, time
def cpu(path):
    try:
        for line in open(path + "/cpu.stat"):
            k, _, val = line.partition(" ")
            if k == "usage_usec":
                return int(val)
    except OSError:
        return 0
    return 0
print(json.dumps({"ts": time.time(),
                  "us": cpu("/sys/fs/cgroup/system.slice/arx.service") +
                        cpu("/sys/fs/cgroup/arx.slice/arx-maintenance.slice")}))
PY
}
sleep $((SETTLE_MIN * 60))        # el primer barrido aprende y consulta a dpkg: no cuenta
A=$(cpu_sample)
sleep $((IDLE_MIN * 60))
B=$(cpu_sample)
CPU=$(python3 - "$A" "$B" <<'PY'
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
wall = (b["ts"] - a["ts"]) * 1e6
print(f"{100 * (b['us'] - a['us']) / wall:.3f}" if wall > 0 else "0.000")
PY
)
echo "  CPU de Arx en reposo: ${CPU} %"
if python3 -c "import sys; sys.exit(0 if float('$CPU')<$MAX_CPU_PCT else 1)"; then
  pass "CPU en reposo < ${MAX_CPU_PCT} %"
else
  fail "CPU en reposo ${CPU} % ≥ ${MAX_CPU_PCT} %"
fi

echo
[ "$FAILED" = 0 ] && echo "RESULT: ok" || echo "RESULT: FAIL (esperado hasta que M5 esté implementado)"
exit "$FAILED"
