#!/usr/bin/env bash
# Field lab, container guest: Arx inside an unprivileged LXD system container, the way many homelabs run
# services (Proxmox LXC). The kernel is the host's, so auditd cannot run inside and some watches are not
# available. What must hold: Arx installs, says clearly what it cannot do there, raises no false high or
# critical alert, does not crash, and still detects a sudoers grant.
#
#   sudo DEB=dist/arx_all.deb OUT=lxc-out GUARD_MIN=20 bash lab/field-lxc.sh
set -uo pipefail
DEB=${DEB:-dist/arx_all.deb}
OUT=${OUT:-lxc-out}
GUARD_MIN=${GUARD_MIN:-20}
IMAGE=${IMAGE:-ubuntu:24.04}
CT=arx-guest
KEY="a long key for the field lab"    # the superadmin of this disposable container
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
LXC_T0=$(date +%s)    # el contenedor comparte el reloj del host: el journal que se guarda, desde aquí
LOG="$OUT/actions.log"
: > "$LOG"
: > "$OUT/marks.env"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
mark() { printf '%s=%s\n' "$1" "$2" >> "$OUT/marks.env"; }
# shellcheck source=lab/setup-arx.sh
. "$HERE/setup-arx.sh"
in_ct() { lxc exec "$CT" -- bash -c "$1"; }

log "== LXD and an unprivileged $IMAGE container"
command -v lxc >/dev/null 2>&1 || snap install lxd >/dev/null
lxd waitready --timeout=120
lxd init --auto
# Docker's firewall rules drop forwarded traffic, which leaves LXD containers without network
iptables -I DOCKER-USER -j ACCEPT 2>/dev/null || true
lxc launch "$IMAGE" "$CT"
for _ in $(seq 1 60); do in_ct 'getent hosts deb.debian.org archive.ubuntu.com >/dev/null 2>&1' && break; sleep 3; done
lxc config get "$CT" security.privileged | sed 's/^$/false/; s/^/privileged: /' > "$OUT/env.txt"
in_ct 'uname -r; grep PRETTY_NAME /etc/os-release' >> "$OUT/env.txt"
cat "$OUT/env.txt"

log "== install, learn, seal, guard (observe)"
lxc file push "$DEB" "$CT/root/arx_all.deb"
in_ct 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq /root/arx_all.deb' \
    > "$OUT/install.txt" 2>&1
in_ct 'arx --version' | tee -a "$OUT/env.txt" || { log "FAIL: arx did not install"; tail -30 "$OUT/install.txt"; exit 1; }
arx_setup "$KEY" lxc exec "$CT" -- > "$OUT/setup.txt" 2>&1 \
    || { log "FAIL: arx setup"; tail -20 "$OUT/setup.txt"; exit 1; }
in_ct 'arx recon; arx learn; sleep 60; arx learn; arx learn --seal' > "$OUT/learn.txt" 2>&1; rc=$?; log "learn and seal rc=$rc"
[ "$rc" = 0 ] || { tail -20 "$OUT/learn.txt"; exit 1; }
in_ct 'arx service install' > "$OUT/service.txt" 2>&1; log "service install rc=$?"
sleep 20
# Active, and still the same process a little later: a service that keeps starting again is active now and then.
first=$(in_ct 'systemctl show arx -p MainPID --value')
sleep 20
if ! in_ct 'systemctl is-active -q arx' || [ "$first" = 0 ] || [ "$first" != "$(in_ct 'systemctl show arx -p MainPID --value')" ]; then
    log "FAIL: arx.service does not stay active after install"
    in_ct "journalctl -u arx --no-pager --since @$LXC_T0 | tail -40"
    exit 1
fi
mark soak_start "$(date -u +%FT%TZ)"
end=$(( $(date +%s) + GUARD_MIN * 60 ))
n=0
while [ "$(date +%s)" -lt "$end" ]; do
    printf '{"ts": %s, "active": "%s", "cpu_ns": %s, "mem": %s, "restarts": %s}\n' "$(date +%s)" \
        "$(in_ct 'systemctl is-active arx')" \
        "$(in_ct 'systemctl show arx -p CPUUsageNSec --value' | sed 's/[^0-9]//g; s/^$/0/')" \
        "$(in_ct 'systemctl show arx -p MemoryCurrent --value' | sed 's/[^0-9]//g; s/^$/0/')" \
        "$(in_ct 'systemctl show arx -p NRestarts --value' | sed 's/[^0-9]//g; s/^$/0/')" >> "$OUT/samples.jsonl"
    if [ $((n % 5)) = 0 ]; then
        log "ordinary activity: apt update, restart cron, rotate logs"
        in_ct 'apt-get update -qq >/dev/null 2>&1; systemctl restart cron 2>/dev/null; logrotate -f /etc/logrotate.conf 2>/dev/null' || true
    fi
    n=$((n + 1))
    sleep 60
done
mark soak_end "$(date -u +%FT%TZ)"

log "== positive control: a sudoers grant"
mark control_start "$(date -u +%FT%TZ)"
t0=$(date +%s)
in_ct "printf 'nobody ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/zz-field-control; chmod 440 /etc/sudoers.d/zz-field-control"
detected=0
for _ in $(seq 1 24); do
    in_ct 'grep -q zz-field-control /var/lib/arx/incidents.jsonl 2>/dev/null' && { detected=1; break; }
    sleep 5
done
mark control_detected_after_s "$(( $(date +%s) - t0 ))"
mark control_detected "$detected"
in_ct 'rm -f /etc/sudoers.d/zz-field-control'
sleep 40
mark control_end "$(date -u +%FT%TZ)"

log "== collect"
in_ct 'cat /var/lib/arx/incidents.jsonl' > "$OUT/incidents.jsonl" 2>/dev/null
in_ct "journalctl -u arx --no-pager --since @$LXC_T0" > "$OUT/journal.txt" 2>&1
in_ct 'arx status' > "$OUT/status.txt" 2>&1
in_ct 'arx doctor' > "$OUT/doctor.txt" 2>&1
python3 "$HERE/field/summarize.py" "$OUT"
