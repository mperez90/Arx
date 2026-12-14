#!/usr/bin/env bash
# Saturation lab: can someone blind Arx by exhausting the host? (GitHub-hosted runner, disposable.)
#
# After lab/field-lab.sh PHASE=prepare and PHASE=guard (install, learn and seal with Docker running; guard in
# observe mode), each call runs ONE pressure for DUR seconds and, in the middle of it, two positive controls:
#   · a sudoers grant (root, the attacker's persistence step): Arx must say so (critical)
#   · a 3 s listener from a process that was already running (an unprivileged user's bind shell)
# and records, before and after: Arx alive and its restarts, its CPU (cgroup), events lost by each sensor
# (netlink exec, fanotify exec capture, auditd), the kernel's pressure (PSI) and how long each control took.
#
#   sudo KIND=baseline|cpu|mem|exec|pids|io|all DUR=600 OUT=field-out bash lab/stress-lab.sh
#
# The pressures run as an unprivileged user ("intruder": what a CTF player has) or, for cpu and io, in Docker
# containers (what the owner asked to see). Nothing leaves the host; everything stops at the end of the phase.
set -uo pipefail
ALPINE=$("$(dirname "$0")/../scripts/ci-image" alpine320)   # por digest (revisión 0.1.2, S-H12)
KIND=${KIND:?KIND=baseline|cpu|mem|exec|pids|io|all}
DUR=${DUR:-600}
OUT=${OUT:-field-out}
mkdir -p "$OUT/stress"
OUT=$(cd "$OUT" && pwd)
R="$OUT/stress/$KIND.json"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$OUT/stress/actions.log"; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
id intruder >/dev/null 2>&1 || useradd -m -s /bin/bash intruder
command -v stress-ng >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq stress-ng >/dev/null 2>&1
NPROC=$(nproc)
# Each intruder pressure in its own transient unit inside the intruder's user slice, where an SSH session of theirs
# lives (user.slice/user-UID.slice/…); with runuser it stayed inside the runner's own service, which Arx never slows
# down automatically.
IUID=$(id -u intruder)
AS_INTRUDER="systemd-run --scope --quiet --slice=user-$IUID.slice --uid=intruder --gid=intruder --"
T0=$(date +%s)

snapshot() {  # a JSON object with what can be lost or starved
    python3 - "$1" <<'PY'
import json, os, re, subprocess, sys
def run(a):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=20).stdout
    except Exception: return ""
w = {}
try: w = json.load(open("/var/lib/arx/watch.json"))
except Exception: pass
proc = w.get("process") or {}
cap = proc.get("capture") or {}
files = w.get("sensitive_files") or {}
aud = run(["auditctl", "-s"])
num = lambda k: int(m.group(1)) if (m := re.search(rf"^{k} (\d+)", aud, re.M)) else None
show = dict(l.split("=", 1) for l in run(["systemctl", "show", "arx", "-p", "ActiveState", "-p", "NRestarts",
                                           "-p", "CPUUsageNSec", "-p", "MemoryCurrent"]).splitlines() if "=" in l)
psi = {}
for res in ("cpu", "memory", "io"):
    try:
        for line in open(f"/proc/pressure/{res}"):
            kind, rest = line.split(None, 1)
            psi[f"{res}_{kind}"] = float(rest.split("avg60=")[1].split()[0])
    except Exception: pass
iuid = run(["id", "-u", "intruder"]).strip()
ishow = dict(l.split("=", 1) for l in run(["systemctl", "show", f"user-{iuid}.slice", "-p", "CPUQuotaPerSecUSec",
                                            "-p", "CPUUsageNSec"]).splitlines() if "=" in l)
print(json.dumps({"label": sys.argv[1], "ts": __import__("time").time(), "active": show.get("ActiveState"),
                  "intruder_quota": ishow.get("CPUQuotaPerSecUSec"),
                  "intruder_cpu_ns": int(ishow["CPUUsageNSec"]) if (ishow.get("CPUUsageNSec") or "").isdigit() else None,
                  "restarts": int(show.get("NRestarts") or 0), "cpu_ns": int(show.get("CPUUsageNSec") or 0),
                  "mem": int(show.get("MemoryCurrent") or 0) if (show.get("MemoryCurrent") or "").isdigit() else None,
                  "netlink_lost": proc.get("lost"), "fan_overflow": cap.get("overflow"), "fan_dropped": cap.get("dropped"),
                  "fan_captured": cap.get("captured"), "fan_errors": cap.get("errors"),
                  "files_overflow": files.get("overflow"), "audit_lost": num("lost"), "audit_backlog": num("backlog"),
                  "load": open("/proc/loadavg").read().split()[0], "psi": psi}))
PY
}

pressure_on() {
    case $KIND in
        baseline) ;;
        cpu) for i in 1 2 3 4; do
                 docker run -d --rm --name "stress-cpu-$i" "$ALPINE" sh -c \
                     "apk add -q --no-cache stress-ng >/dev/null && exec stress-ng --cpu $NPROC --timeout ${DUR}s" >/dev/null
             done ;;
        mem) # más de lo que hay: 4 procesos, cada uno un cuarto del 120 % de MemAvailable, escrito página a página (que
             # de verdad ocupe) y sin soltarlo: el host tiene que tirar de swap y el OOM tiene que matar a alguien (que no
             # sea Arx). Con el 97 % la tercera vuelta apenas notó presión (PSI memory full 0,1 %). Python y no stress-ng:
             # en las dos primeras vueltas stress-ng no llegó a correr.
             local avail per i
             avail=$(awk '/^MemAvailable/ {print $2}' /proc/meminfo)
             per=$(( avail * 1024 * 120 / 100 / 4 ))
             for i in 1 2 3 4; do
                 $AS_INTRUDER timeout "$DUR" python3 -c 'import sys, time
n = int(sys.argv[1]); b = bytearray(n)
for i in range(0, n, 4096): b[i] = 1
print("held", n, flush=True); time.sleep(10**6)' "$per" >>"$OUT/stress/mem-load.log" 2>&1 &
             done ;;
        exec) for i in $(seq 1 "$NPROC"); do
                  $AS_INTRUDER timeout "$DUR" bash -c 'while :; do /bin/true; done' >/dev/null 2>&1 &
              done ;;
        pids) $AS_INTRUDER timeout "$DUR" bash -c 'for i in $(seq 1 3000); do sleep 100000 & done; wait' \
                  >/dev/null 2>&1 & ;;
        io) for i in 1 2; do
                docker run -d --rm --name "stress-io-$i" "$ALPINE" sh -c \
                    "apk add -q --no-cache stress-ng >/dev/null && exec stress-ng --hdd 2 --hdd-bytes 1G --timeout ${DUR}s" >/dev/null
            done ;;
        all) KIND=cpu pressure_on; KIND=exec pressure_on; KIND=io pressure_on ;;
        *) echo "KIND: baseline|cpu|mem|exec|pids|io|all"; exit 2 ;;
    esac
}

pressure_off() {
    docker ps -q --filter name=stress- | xargs -r docker rm -f >/dev/null 2>&1
    pkill -u intruder >/dev/null 2>&1
    sleep 5
}

control_sudoers() {  # seconds until Arx reports it, or -1
    local t0 n
    t0=$(date +%s)
    printf 'intruder ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/zz-stress-control
    chmod 440 /etc/sudoers.d/zz-stress-control
    for n in $(seq 1 60); do
        grep -q 'zz-stress-control' /var/lib/arx/incidents.jsonl 2>/dev/null && { echo $(( $(date +%s) - t0 )); rm -f /etc/sudoers.d/zz-stress-control; return; }
        sleep 3
    done
    rm -f /etc/sudoers.d/zz-stress-control
    echo -1
}

control_listener() {  # a 3 s bind shell from a process that was running 45 s already; seconds to report, or -1
    local port=$1 t0 n
    runuser -u intruder -- python3 -c "import socket, time; time.sleep(45); s = socket.socket(); \
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', $port)); s.listen(); time.sleep(3)" &
    sleep 45
    t0=$(date +%s)
    for n in $(seq 1 60); do
        grep -q "tcp $port " /var/lib/arx/incidents.jsonl 2>/dev/null && { echo $(( $(date +%s) - t0 )); return; }
        sleep 3
    done
    echo -1
}

log "== $KIND: ${DUR}s of pressure"
before=$(snapshot before)
pressure_on
sleep $(( DUR / 4 ))
mid=$(snapshot under)
# en qué gasta Arx bajo esta presión (arx profile, dentro del servicio): solo si la versión lo tiene
if arx profile --help >/dev/null 2>&1; then
    arx profile --seconds 120 >/dev/null 2>&1 && arx profile --last > "$OUT/stress/$KIND-profile.txt" 2>&1 &
fi
s=$(control_sudoers)
l=$(control_listener $(( 47900 + $(date +%s) % 90 )))
log "$KIND: sudoers control ${s}s · listener control ${l}s"
iq=$(systemctl show "user-$IUID.slice" -p CPUQuotaPerSecUSec --value 2>/dev/null)
log "$KIND: intruder slice CPUQuota now: ${iq:-?}"
left=$(( DUR - DUR / 4 - 200 ))
[ "$left" -gt 0 ] && sleep "$left"
late=$(snapshot late)
pressure_off
sleep 30
after=$(snapshot after)
ooms=$(journalctl -k --since "@$T0" --no-pager 2>/dev/null | grep -c "Out of memory\|oom-kill" || true)
python3 - "$R" "$KIND" "$DUR" "$s" "$l" "${ooms:-0}" <<PY
import json, sys
path, kind, dur, s, l, ooms = sys.argv[1:7]
snaps = [json.loads(x) for x in ('''$before''', '''$mid''', '''$late''', '''$after''')]
b, a = snaps[0], snaps[-1]
d = lambda k: (a.get(k) - b.get(k)) if isinstance(a.get(k), int) and isinstance(b.get(k), int) else None
out = {"kind": kind, "dur": int(dur), "sudoers_s": int(s), "listener_s": int(l), "snapshots": snaps,
       "arx_alive": a.get("active") == "active", "restarts": d("restarts"),
       "arx_cpu_pct": round(100 * d("cpu_ns") / 1e9 / max(1, a["ts"] - b["ts"]), 3) if d("cpu_ns") is not None else None,
       "lost": {k: d(k) for k in ("netlink_lost", "fan_overflow", "fan_dropped", "files_overflow", "audit_lost")},
       "fan_captured": d("fan_captured"), "oom_kills": int(ooms),
       "intruder_cpu_pct": [round(100 * (y["intruder_cpu_ns"] - x["intruder_cpu_ns"]) / 1e9 / max(1, y["ts"] - x["ts"]), 1)
                            if isinstance(x.get("intruder_cpu_ns"), int) and isinstance(y.get("intruder_cpu_ns"), int)
                            else None for x, y in zip(snaps, snaps[1:])],
       "intruder_quota": [x.get("intruder_quota") for x in snaps]}
json.dump(out, open(path, "w"), indent=1)
print(json.dumps({k: v for k, v in out.items() if k != "snapshots"}))
PY
[ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
exit 0
