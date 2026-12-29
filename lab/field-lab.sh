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
# In one go:
#   sudo SOAK_MIN=240 DEB=dist/arx_all.deb OUT=field-out bash lab/field-lab.sh
# Or by phases, saving OUT between them (the workflow does this, so a run that takes its runner down still leaves
# its results up to the last phase; lab/field/flight.sh records the host's health in between):
#   PHASE=prepare · PHASE=guard · PHASE=soak PART_MIN=n [RESTART_DOCKER=1] (repeat) · PHASE=finish
set -uo pipefail
PHASE=${PHASE:-all}
SOAK_MIN=${SOAK_MIN:-240}
PART_MIN=${PART_MIN:-$SOAK_MIN}
if [ -n "${PART24:-}" ]; then          # a share of the soak, in 24ths (the workflow's parts)
    PART_MIN=$(( SOAK_MIN * PART24 / 24 )); [ "$PART_MIN" -ge 1 ] || PART_MIN=1
fi
RESTART_DOCKER=${RESTART_DOCKER:-}
STEP_S=${STEP_S:-300}            # one ordinary action every 5 minutes while guarding
LEARN_GAP_S=${LEARN_GAP_S:-300}  # between learning passes
DEB=${DEB:-dist/arx_all.deb}
OUT=${OUT:-field-out}
VARIANT=${VARIANT:-default}
KEY="a long key for the field lab"    # the superadmin of this disposable machine
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# el comienzo de esta corrida (la primera fase lo apunta; las siguientes lo leen): el journal, desde ahí
[ -s "$OUT/t0" ] || date +%s > "$OUT/t0"
FIELD_T0=$(cat "$OUT/t0")
LOG="$OUT/actions.log"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
mark() { printf '%s=%s\n' "$1" "$2" >> "$OUT/marks.env"; }
export DEBIAN_FRONTEND=noninteractive
# shellcheck source=lab/setup-arx.sh
. "$HERE/setup-arx.sh"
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
# The step number goes on across phases, so the run is the same whether it is done in one go or by phases.
next_step() { local s; s=$(cat "$OUT/step" 2>/dev/null || echo 0); echo $((s + 1)) > "$OUT/step"; echo "$s"; }

# What a phase leaves behind: enough to read the run if the next phase never ends.
save() {
    cp /var/lib/arx/incidents.jsonl "$OUT/" 2>/dev/null || : > "$OUT/incidents.jsonl"
    journalctl -u arx --no-pager --since "@$FIELD_T0" > "$OUT/journal.txt" 2>&1
    journalctl -k --no-pager -o short-monotonic --since "@$FIELD_T0" > "$OUT/kernel.txt" 2>&1
    systemctl show arx > "$OUT/arx-unit.txt" 2>&1
    arx status > "$OUT/status.txt" 2>&1
    mark "saved_$1" "$(date -u +%FT%TZ)"
    [ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
    return 0
}

prepare() {
    local rc
    : > "$LOG"
    : > "$OUT/marks.env"
    echo 0 > "$OUT/step"
    {
        echo "kernel: $(uname -r) $(uname -m)"
        grep -E '^(PRETTY_NAME)=' /etc/os-release
        echo "python3: $(python3 --version 2>&1)"
        echo "docker: $(docker --version 2>/dev/null || echo none)"
        echo "cpus: $(nproc) · mem: $(free -m | awk '/Mem:/ {print $2}') MB · swap: $(free -m | awk '/Swap:/ {print $2}') MB"
        echo "variant: $VARIANT"
    } > "$OUT/env.txt"
    cat "$OUT/env.txt"
    # The recorder starts before Arx: what the host looked like before is part of the comparison.
    systemd-run --unit field-flight --collect /bin/bash "$HERE/field/flight.sh" "$OUT" \
        >/dev/null 2>&1 || log "flight recorder did not start"

    log "== 1. install (containers already running)"
    workload_start
    apt-get update -qq >/dev/null 2>&1
    apt-get install -y -qq "./$DEB" >"$OUT/install.txt" 2>&1 || apt-get install -y -qq "$DEB" >>"$OUT/install.txt" 2>&1
    arx --version | tee -a "$OUT/env.txt" || { log "FAIL: arx did not install"; tail -20 "$OUT/install.txt"; return 1; }

    log "== 2. setup, recon, learn and seal, with ordinary activity in between"
    arx_setup "$KEY" >"$OUT/setup.txt" 2>&1; rc=$?
    # What follows measures a configured server: without the setup there is nothing to measure for hours.
    [ "$rc" = 0 ] || { log "FAIL: arx setup rc=$rc"; tail -20 "$OUT/setup.txt"; return 1; }
    arx recon >"$OUT/recon.txt" 2>&1
    for pass in 1 2; do
        arx learn >>"$OUT/learn.txt" 2>&1; log "learn pass $pass rc=$?"
        end=$(( $(date +%s) + LEARN_GAP_S ))
        while [ "$(date +%s)" -lt "$end" ]; do run_step "$(next_step)"; sleep 20; done
    done
    arx learn --seal >>"$OUT/learn.txt" 2>&1; rc=$?; log "seal rc=$rc"
    [ "$rc" = 0 ] || { log "FAIL: the baseline was not sealed"; tail -20 "$OUT/learn.txt"; return 1; }
}

guard() {
    if [ -n "${ENFORCE:-}" ]; then
        arx service install --enforce >"$OUT/service.txt" 2>&1; log "service install (enforce) rc=$?"
    else
        arx service install >"$OUT/service.txt" 2>&1; log "service install (observe) rc=$?"
    fi
    sleep 20
    # Active, and still the same process a little later: a service that keeps starting again is active now and then.
    local first; first=$(systemctl show arx -p MainPID --value)
    sleep 20
    if ! systemctl is-active -q arx || [ "$first" = 0 ] || [ "$first" != "$(systemctl show arx -p MainPID --value)" ]; then
        log "FAIL: arx.service does not stay active after install"
        journalctl -u arx --no-pager --since "@$FIELD_T0" | tail -40
        return 1
    fi
    mark soak_start "$(date -u +%FT%TZ)"
    log "== 3. guard in observe mode for $SOAK_MIN min"
}

soak() {
    local end=$(( $(date +%s) + PART_MIN * 60 ))
    if [ -n "$RESTART_DOCKER" ]; then
        log "restart the docker daemon (containers come back on their own)"
        systemctl restart docker
    fi
    while [ "$(date +%s)" -lt "$end" ]; do
        run_step "$(next_step)"
        sleep "$STEP_S"
    done
}

finish() {
    mark soak_end "$(date -u +%FT%TZ)"
    log "== 4. positive control: a sudoers grant"
    mark control_start "$(date -u +%FT%TZ)"
    local t0 detected=0
    t0=$(date +%s)
    printf 'nobody ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/zz-field-control
    chmod 440 /etc/sudoers.d/zz-field-control
    for _ in $(seq 1 24); do
        if grep -q 'zz-field-control' /var/lib/arx/incidents.jsonl 2>/dev/null; then detected=1; break; fi
        sleep 5
    done
    mark control_detected_after_s "$(( $(date +%s) - t0 ))"
    mark control_detected "$detected"
    rm -f /etc/sudoers.d/zz-field-control
    # A bind shell that hides between sweeps: a process that has been running for 45 s (its exec already woke Arx
    # and found nothing) opens a port for 3 s. Only the port watcher (sock_diag every 2 s) can see it.
    log "== 4b. positive control: a 3 s listener from a process that was already running"
    local detected2=0
    python3 -c "import socket, time; time.sleep(45); s = socket.socket(); \
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', 47999)); s.listen(); time.sleep(3)"
    for _ in $(seq 1 12); do
        if grep -q 'tcp 47999' /var/lib/arx/incidents.jsonl 2>/dev/null; then detected2=1; break; fi
        sleep 5
    done
    mark control2_detected "$detected2"
    log "short listener detected: $detected2"
    sleep 40
    mark control_end "$(date -u +%FT%TZ)"
    log "control detected: $detected"

    log "== 5. collect"
    systemctl stop field-flight 2>/dev/null
    arx doctor > "$OUT/doctor.txt" 2>&1
    docker ps -a > "$OUT/docker-ps.txt" 2>&1
    systemctl --failed --no-pager > "$OUT/failed-units.txt" 2>&1
    save finish
    python3 "$HERE/field/summarize.py" "$OUT"
    local rc=$?
    [ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
    return $rc
}

case $PHASE in
    prepare) prepare; rc=$?; save prepare; exit $rc ;;
    guard)   guard; rc=$?; save guard; exit $rc ;;
    soak)    soak; save "soak_$(date +%s)" ;;
    finish)  finish; exit $? ;;
    all)     prepare || { save prepare; exit 1; }
             guard || { save guard; exit 1; }
             PART_MIN=$((SOAK_MIN / 2)); soak
             PART_MIN=$((SOAK_MIN - SOAK_MIN / 2)); RESTART_DOCKER=1; soak
             finish ;;
    *)       echo "PHASE: prepare, guard, soak, finish or all"; exit 2 ;;
esac
