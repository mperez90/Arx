#!/usr/bin/env bash
# Field lab: Arx on a real VM that looks like a self-hoster's Docker server (in CI, a GitHub-hosted runner).
#
# 1. Install the package the way install.sh does, with containers already running.
# 2. Learn and seal while ordinary Docker activity goes on, as a user would over a few days (compressed).
# 3. Guard in observe mode for SOAK_MIN minutes of ordinary activity, sampling Arx's CPU and memory.
# 4. Plant one known threat (a sudoers grant) as a positive control: 0 false alerts only means something if
#    Arx was really watching.
# 5. Collect everything in OUT and write a summary (lab/field/summarize.py).
#
# Nothing in steps 1-3 is an attack, so every high or critical alert outside the control is a false positive.
# It measures what pilots on our own servers cannot: noise and cost on hosts like our users'.
#
#   sudo SOAK_MIN=240 DEB=dist/arx_all.deb OUT=field-out bash lab/field-lab.sh
set -uo pipefail
SOAK_MIN=${SOAK_MIN:-240}
STEP_S=${STEP_S:-300}            # one ordinary action every 5 minutes while guarding
LEARN_GAP_S=${LEARN_GAP_S:-300}  # between learning passes
DEB=${DEB:-dist/arx_all.deb}
OUT=${OUT:-field-out}
WORD=field-lab-word
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
LOG="$OUT/actions.log"
: > "$LOG"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
mark() { printf '%s=%s\n' "$1" "$2" >> "$OUT/marks.env"; }
export DEBIAN_FRONTEND=noninteractive
: > "$OUT/marks.env"
# shellcheck source=lab/field/workload.sh
source "$HERE/field/workload.sh"
# An ordinary action that hangs (a slow pull, a database that never comes up) must not stall the run.
run_step() {
    workload_step "$1" &
    local p=$! w
    ( sleep 180; kill -TERM "$p" 2>/dev/null && log "step $1: timed out after 180 s" ) &
    w=$!
    wait "$p"
    kill "$w" 2>/dev/null
}

{
    echo "kernel: $(uname -r) $(uname -m)"
    grep -E '^(PRETTY_NAME)=' /etc/os-release
    echo "python3: $(python3 --version 2>&1)"
    echo "docker: $(docker --version 2>/dev/null || echo none)"
    echo "cpus: $(nproc) · mem: $(free -m | awk '/Mem:/ {print $2}') MB"
} > "$OUT/env.txt"
cat "$OUT/env.txt"

log "== 1. install (containers already running)"
workload_start
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq "./$DEB" >"$OUT/install.txt" 2>&1 || apt-get install -y -qq "$DEB" >>"$OUT/install.txt" 2>&1
arx --version | tee -a "$OUT/env.txt" || { log "FAIL: arx did not install"; tail -20 "$OUT/install.txt"; exit 1; }

log "== 2. setup, recon, learn and seal, with ordinary activity in between"
printf '%s\n' "en" "" "" "" "$WORD" "$WORD" "" "" "1" "" "core" "" "" "high" "block" | arx setup >"$OUT/setup.txt" 2>&1
arx recon >"$OUT/recon.txt" 2>&1
step=0
for pass in 1 2; do
    arx learn >>"$OUT/learn.txt" 2>&1; log "learn pass $pass rc=$?"
    end=$(( $(date +%s) + LEARN_GAP_S ))
    while [ "$(date +%s)" -lt "$end" ]; do run_step $step; step=$((step + 1)); sleep 20; done
done
arx learn --seal >>"$OUT/learn.txt" 2>&1; log "seal rc=$?"
arx service install >"$OUT/service.txt" 2>&1; log "service install (observe) rc=$?"
sleep 20
systemctl is-active -q arx || { log "FAIL: arx.service is not active after install"; journalctl -u arx --no-pager | tail -40; }

log "== 3. guard in observe mode for $SOAK_MIN min"
mark soak_start "$(date -u +%FT%TZ)"
sample() {
    while true; do
        printf '{"ts": %s, "active": "%s", "cpu_ns": %s, "mem": %s, "restarts": %s}\n' "$(date +%s)" \
            "$(systemctl is-active arx)" \
            "$(systemctl show arx -p CPUUsageNSec --value | sed 's/[^0-9]//g; s/^$/0/')" \
            "$(systemctl show arx -p MemoryCurrent --value | sed 's/[^0-9]//g; s/^$/0/')" \
            "$(systemctl show arx -p NRestarts --value | sed 's/[^0-9]//g; s/^$/0/')" >> "$OUT/samples.jsonl"
        sleep 60
    done
}
sample &
SAMPLER=$!
trap 'kill $SAMPLER 2>/dev/null' EXIT
end=$(( $(date +%s) + SOAK_MIN * 60 ))
half=$(( $(date +%s) + SOAK_MIN * 30 ))
restarted_docker=0
while [ "$(date +%s)" -lt "$end" ]; do
    run_step $step; step=$((step + 1))
    if [ $restarted_docker = 0 ] && [ "$(date +%s)" -ge "$half" ]; then
        log "step $step: restart the docker daemon (containers come back on their own)"
        systemctl restart docker; restarted_docker=1
    fi
    sleep "$STEP_S"
done
mark soak_end "$(date -u +%FT%TZ)"

log "== 4. positive control: a sudoers grant"
mark control_start "$(date -u +%FT%TZ)"
t0=$(date +%s)
printf 'nobody ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/zz-field-control
chmod 440 /etc/sudoers.d/zz-field-control
detected=0
for _ in $(seq 1 24); do
    if grep -q 'zz-field-control' /var/lib/arx/incidents.jsonl 2>/dev/null; then detected=1; break; fi
    sleep 5
done
mark control_detected_after_s "$(( $(date +%s) - t0 ))"
mark control_detected "$detected"
rm -f /etc/sudoers.d/zz-field-control
sleep 40
mark control_end "$(date -u +%FT%TZ)"
log "control detected: $detected"

log "== 5. collect"
kill $SAMPLER 2>/dev/null
cp /var/lib/arx/incidents.jsonl "$OUT/" 2>/dev/null || : > "$OUT/incidents.jsonl"
journalctl -u arx --no-pager > "$OUT/journal.txt" 2>&1
arx status > "$OUT/status.txt" 2>&1
arx doctor > "$OUT/doctor.txt" 2>&1
docker ps -a > "$OUT/docker-ps.txt" 2>&1
systemctl --failed --no-pager > "$OUT/failed-units.txt" 2>&1
python3 "$HERE/field/summarize.py" "$OUT"
