#!/usr/bin/env bash
# Diagnosis of the 24.04 x64 runner loss: start Arx's guard and watch the host from the step's own live log.
#
# The runner dies without logs, so everything goes to stdout as it happens: the kernel log (dmesg -w, started BEFORE
# Arx), the hung-task detector at 10 s, and, when one exec takes more than 2 s, a dump of every blocked task
# (sysrq w) plus the kernel stack of each of Arx's threads. The watch loop uses shell builtins only (no exec): if
# execs hang, it keeps reporting. Ordinary Docker activity (lab/field/workload.sh) runs in between, as in the lab.
#
#   sudo bash lab/field/diag-watch.sh MINUTES OUT
set -u
MIN=${1:-100}
OUT=${2:-field-out}
DIAG_T0=$(date +%s)   # el journal que se guarda, desde aquí
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
log() { printf '%s %s\n' "$(date -u +%T)" "$*"; }

sysctl -qw kernel.hung_task_timeout_secs=10 kernel.hung_task_warnings=-1 kernel.sysrq=1 2>/dev/null
sysctl -qw kernel.hung_task_all_cpu_backtrace=1 2>/dev/null
dmesg -w -T 2>/dev/null | grep --line-buffered -vE 'apparmor=|audit: type=1(300|400)' | sed -u 's/^/KERNEL /' &

fifo=$(mktemp -u); mkfifo "$fifo"; exec 3<>"$fifo"
pause() { read -r -t "$1" -u 3 _; }   # a sleep with no exec

log "start the guard (observe)"
arx service install > "$OUT/service.txt" 2>&1; log "service install rc=$?"
pid=$(systemctl show arx -p MainPID --value)
log "arx pid $pid"

dump_arx() {
    local t name stack
    for t in /proc/"$pid"/task/*; do
        name=$(<"$t/comm"); stack=""
        while read -r line; do stack+="${line%%+*} < "; done < "$t/stack"
        printf 'ARX-THREAD %s %s wchan=%s stack: %s\n' "${t##*/}" "$name" "$(<"$t/wchan")" "${stack:0:600}"
    done 2>/dev/null
}

# shellcheck source=lab/field/workload.sh
source "$HERE/workload.sh"
end=$(( ${EPOCHSECONDS} + MIN * 60 )); n=1000; next_step=0; stalls=0
while [ "${EPOCHSECONDS}" -lt "$end" ]; do
    t0=$EPOCHREALTIME
    /bin/true & tp=$!
    while kill -0 "$tp" 2>/dev/null; do
        pause 0.1
        el=$(( (${EPOCHREALTIME/./} - ${t0/./}) / 1000 ))
        if [ "$el" -gt 2000 ]; then
            stalls=$((stalls + 1))
            printf 'EXEC STALL %d ms (stall #%d) · arx fanotify groups: %s\n' "$el" "$stalls" \
                "$(grep -c '^fanotify flags' /proc/"$pid"/fdinfo/* 2>/dev/null | grep -vc ':0$')"
            echo w > /proc/sysrq-trigger
            dump_arx
            pause 5
            [ "$stalls" -ge 6 ] && { printf 'EXEC STALL persistent: giving up the watch\n'; exit 3; }
        fi
    done
    wait "$tp" 2>/dev/null
    if [ "${EPOCHSECONDS}" -ge "$next_step" ]; then
        printf 'STATUS %s · load %s · memavail %s kB · arx %s\n' "$(date -u +%T)" "$(</proc/loadavg)" \
            "$(while read -r k v _; do [ "$k" = MemAvailable: ] && echo "$v"; done < /proc/meminfo)" \
            "$(systemctl is-active arx)"
        ( workload_step "$n" > /dev/null 2>&1 ) & n=$((n + 1))
        next_step=$(( ${EPOCHSECONDS} + 60 ))
    fi
    pause 2
done
log "watch done: $stalls stall(s)"
cp /var/lib/arx/incidents.jsonl "$OUT/" 2>/dev/null
journalctl -u arx --no-pager --since "@$DIAG_T0" > "$OUT/journal.txt" 2>&1
journalctl -k --no-pager -o short-monotonic --since "@$DIAG_T0" > "$OUT/kernel.txt" 2>&1
exit 0
