#!/usr/bin/env bash
# Soak de memoria y CPU del guardián (B47; campo 0.1.2rc3, H1 y H2): muestrea RSS, hilos, fds y el cgroup de Arx
# (memoria anónima y de ficheros, eventos de tope, presión de memoria) y la CPU de arx, arx-gate y arx-dnsearly mientras
# el host hace su trabajo normal (logins SSH, reinicios de servicios, apt instala y quita un paquete). Nada de esto es
# un ataque. Requiere Arx ya instalado y activo en la VM (por ejemplo, tras exec-lab).
#   ARX_LIMA_VICTIM=arx-deb13-rc9 SOAK_MIN=180 bash lab/soak-memory.sh
# Salida: una línea TSV por muestra y, al final, el crecimiento por tramos y el veredicto:
#   · la memoria anónima de la segunda mitad crece menos de SOAK_MAX_MB_H MB/h (por defecto 2);
#   · el pico de memoria anónima queda por debajo de SOAK_MAX_CAP (por defecto 0,70) de su tope (memory.high/max);
#   · sin reinicios del servicio ni eventos de tope durante la ventana.
set -uo pipefail
VM=${ARX_LIMA_VICTIM:-arx-victim}
MIN=${SOAK_MIN:-120}
EVERY=${SOAK_EVERY_S:-60}
PKG=${SOAK_PKG:-sl}
OUT=${SOAK_OUT:-$(mktemp)}
v() { limactl shell "$VM" sudo "$@"; }

sample() {
  v python3 - <<'PY'
import os, subprocess, time
def show(unit, prop):
    return subprocess.run(["systemctl", "show", unit, "-p", prop, "--value"], capture_output=True, text=True).stdout.strip()
def read(path):
    try:
        return open(path).read().strip()
    except OSError:
        return ""
def kv(text):
    return {p[0]: p[1] for p in (line.split() for line in text.splitlines()) if len(p) >= 2}
def cap(svc):
    vals = [int(x) for x in (read(f"{svc}/memory.high"), read(f"{svc}/memory.max")) if x.isdigit()]
    return min(vals) if vals else 0
def full60(svc):
    for line in read(f"{svc}/memory.pressure").splitlines():
        if line.startswith("full "):
            return line.split("avg60=")[1].split()[0]
    return "0"
pid = show("arx", "MainPID")
status = dict(line.split(":", 1) for line in read(f"/proc/{pid}/status").splitlines() if ":" in line)
kb = lambda key: status.get(key, "- kB").split()[0]
try:
    fds = len(os.listdir(f"/proc/{pid}/fd"))
except OSError:
    fds = "-"
svc, maint = "/sys/fs/cgroup/system.slice/arx.service", "/sys/fs/cgroup/arx.slice/arx-maintenance.slice"
stat = kv(read(f"{svc}/memory.stat"))
cpu = [kv(read(f"/sys/fs/cgroup/system.slice/{u}.service/cpu.stat")).get("usage_usec", "0")
       for u in ("arx", "arx-gate", "arx-dnsearly")]
try:
    incidents = sum(1 for _ in open("/var/lib/arx/incidents.jsonl", "rb"))
except OSError:
    incidents = 0
print("\t".join(map(str, [int(time.time()), show("arx", "InvocationID")[:8], show("arx", "NRestarts"), kb("VmRSS"),
                          kb("VmHWM"), status.get("Threads", "-").strip(), fds, read(f"{svc}/memory.current"),
                          read(f"{svc}/memory.peak"), read(f"{maint}/memory.current"), read(f"{maint}/memory.peak"),
                          incidents, stat.get("anon", "0"), stat.get("file", "0"), cap(svc),
                          kv(read(f"{svc}/memory.events")).get("high", "0"), full60(svc), *cpu])))
PY
}

activity() {  # $1 = minuto
  local m=$1
  v true  # cada orden de Lima es un login SSH real
  if [ $((m % 5)) = 0 ]; then v systemctl restart cron >/dev/null 2>&1; fi
  if [ $((m % 15)) = 7 ]; then
    v bash -c "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=120 install -y -qq $PKG >/dev/null 2>&1 \
      && apt-get -o DPkg::Lock::Timeout=120 purge -y -qq $PKG >/dev/null 2>&1"
  fi
  if [ $((m % 30)) = 13 ]; then v bash -c 'apt-get -o DPkg::Lock::Timeout=120 update -qq >/dev/null 2>&1'; fi
}

v systemctl is-active -q arx || { echo "Arx no está activo en $VM: instálalo antes (p. ej. con exec-lab)" >&2; exit 2; }
{
  echo "# soak $VM · $(v sh -c '. /etc/os-release; echo "$PRETTY_NAME · kernel $(uname -r) · $(python3 --version)"') · ${MIN} min cada ${EVERY} s"
  printf 'ts\tinvocation\trestarts\trss_kb\thwm_kb\tthreads\tfds\tsvc_current\tsvc_peak\tmaint_current\tmaint_peak\tincidents'
  printf '\tanon\tfile\tcap\thigh_events\tfull_avg60\tcpu_arx_us\tcpu_gate_us\tcpu_dns_us\n'
} > "$OUT"
END=$(( $(date +%s) + MIN * 60 ))
m=0
while [ "$(date +%s)" -lt "$END" ]; do
  activity "$m"
  sample | tee -a "$OUT"
  m=$((m + 1))
  sleep "$EVERY"
done

# Crecimiento: mediana de RSS del primer y último cuarto, pendiente de la memoria anónima en la segunda mitad (mínimos
# cuadrados: un escalón suelto no la dispara), su pico frente al tope y la CPU media de cada unidad.
python3 - "$OUT" "${SOAK_MAX_MB_H:-2}" "${SOAK_MAX_CAP:-0.70}" <<'PY' | tee -a "${SOAK_SUMMARY:-/dev/stderr}"
import statistics, sys
rows = [line.rstrip("\n").split("\t") for line in open(sys.argv[1]) if line[:1].isdigit()]
max_mb_h, max_cap = float(sys.argv[2]), float(sys.argv[3])
if len(rows) < 8:
    sys.exit("too few samples")
num = lambda r, i: float(r[i]) if len(r) > i and r[i].replace(".", "", 1).isdigit() else None
inv = {r[1] for r in rows}
rss = [int(r[3]) for r in rows if r[3].isdigit()]
thr = [int(r[5]) for r in rows if r[5].isdigit()]
fds = [int(r[6]) for r in rows if str(r[6]).isdigit()]
q = max(2, len(rss) // 4)
first, last = statistics.median(rss[:q]), statistics.median(rss[-q:])
print(f"samples={len(rows)} invocations={len(inv)} restarts={rows[-1][2]}")
print(f"rss_kb first_quarter_median={first:.0f} last_quarter_median={last:.0f} max={max(rss)} growth={last - first:+.0f} kB")
print(f"threads min={min(thr)} max={max(thr)} · fds min={min(fds)} max={max(fds)}")
half = rows[len(rows) // 2:]
pts = [(int(r[0]) / 3600.0, num(r, 12) / 1e6) for r in half if num(r, 12) is not None]
ok = True
if len(pts) >= 4:
    mx, my = statistics.fmean(p[0] for p in pts), statistics.fmean(p[1] for p in pts)
    slope = sum((x - mx) * (y - my) for x, y in pts) / (sum((x - mx) ** 2 for x, _ in pts) or 1)
    anon = [num(r, 12) for r in rows if num(r, 12) is not None]
    caps = [num(r, 14) for r in rows if num(r, 14)]
    peak = max(anon) / (min(caps) if caps else float("inf"))
    events = [num(r, 15) or 0 for r in rows]
    full = max(num(r, 16) or 0 for r in rows)
    print(f"anon MB first={anon[0] / 1e6:.0f} last={anon[-1] / 1e6:.0f} peak={max(anon) / 1e6:.0f} "
          f"· second_half_slope={slope:+.2f} MB/h · peak/cap={peak:.2f} · high_events +{events[-1] - events[0]:.0f}"
          f" · full_avg60 max {full:.1f} %")
    for name, good in ((f"memoria anónima estable (≤ {max_mb_h} MB/h en la segunda mitad)", slope <= max_mb_h),
                       (f"pico por debajo del {max_cap:.0%} de su tope", peak <= max_cap),
                       ("sin eventos de tope", events[-1] - events[0] == 0),
                       ("sin reinicios del servicio", len(inv) == 1)):
        print(("[PASS] " if good else "[FAIL] ") + name)
        ok = ok and good
span = int(rows[-1][0]) - int(rows[0][0]) or 1
for i, unit in ((17, "arx"), (18, "arx-gate"), (19, "arx-dnsearly")):
    a, b = num(rows[0], i), num(rows[-1], i)
    if a is not None and b is not None and b >= a:
        print(f"cpu {unit}: {100 * (b - a) / 1e6 / span:.2f} % de un núcleo (media de la ventana, con actividad)")
sys.exit(0 if ok else 1)
PY
