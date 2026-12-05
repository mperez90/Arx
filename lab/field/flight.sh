#!/usr/bin/env bash
# Flight recorder for the field lab. Runs as a transient unit (systemd-run), so it outlives each workflow step.
#
# Every 30 s, in flight.jsonl: how long one exec takes, load, available memory and swap, pressure (PSI), processes
# in uninterruptible sleep and where they wait, Arx's fanotify groups and marks, and whether the host still
# reaches github.com. Every 60 s, in samples.jsonl: Arx's CPU, memory and restarts (lab/field/summarize.py).
# The workflow uploads OUT after every phase: if a run takes its runner down, the last upload shows the trend.
#
# A second loop writes heartbeat.txt with shell builtins only (no exec): when execs stall but the host is alive,
# heartbeats go on while flight.jsonl stops.
OUT=${1:?usage: flight.sh OUT}

heartbeat() {
    local fifo="$OUT/.hb.fifo"
    rm -f "$fifo"; mkfifo "$fifo"
    exec 3<>"$fifo"
    while :; do
        printf '%(%s)T\n' -1 >> "$OUT/heartbeat.txt"
        read -r -t 10 -u 3 _
    done
}
heartbeat &

psi() {  # avg10 of "some" or "full" in /proc/pressure/<res>
    local res=$1 kind=$2 line
    while read -r line; do
        case $line in "$kind "*) line=${line#*avg10=}; printf '%s' "${line%% *}"; return ;; esac
    done 2>/dev/null < "/proc/pressure/$res"
    printf 'null'
}

tick=0
while :; do
    t0=$(date +%s%N); /bin/true; t1=$(date +%s%N)
    exec_ms=$(( (t1 - t0) / 1000000 ))
    read -r l1 _ _ _ _ < /proc/loadavg
    mem=$(awk '/^MemAvailable/ {a=$2} /^SwapTotal/ {t=$2} /^SwapFree/ {f=$2} END {printf "%d %d", a/1024, (t-f)/1024}' /proc/meminfo)
    dwait=$(ps -eo stat=,comm=,wchan:28= | awk '$1 ~ /^D/ {n++; w[$2":"$3]++}
        END {printf "%d ", n+0; for (k in w) printf "%s=%d,", k, w[k]}')
    pid=$(systemctl show arx -p MainPID --value 2>/dev/null)
    fan="0 0"; arx_wait=""
    if [ -n "$pid" ] && [ "$pid" != 0 ]; then
        fan=$(awk 'FNR==1 {f=0} /^fanotify flags/ {f=1; g++} f && /^fanotify (sdev|ino|mnt)/ {m++}
            END {printf "%d %d", g+0, m+0}' /proc/"$pid"/fdinfo/* 2>/dev/null)
        arx_wait=$(awk '{w[$0]++} END {for (k in w) printf "%s=%d,", k, w[k]}' /proc/"$pid"/task/*/wchan 2>/dev/null)
    fi
    net=null
    if [ $((tick % 2)) = 0 ]; then
        net="\"$(curl -sS -m 10 -o /dev/null -w '%{http_code}:%{time_total}' https://github.com/robots.txt 2>/dev/null || echo fail)\""
    fi
    nft_lines=null
    if [ $((tick % 10)) = 0 ]; then
        nft_lines=$(nft list table inet arx 2>/dev/null | wc -l)
    fi
    printf '{"ts": %s, "exec_ms": %s, "load1": %s, "memavail_mb": %s, "swap_mb": %s, "psi_cpu": %s, "psi_mem_full": %s, "psi_io_full": %s, "dstate": %s, "dwait": "%s", "fan_groups": %s, "fan_marks": %s, "arx_wait": "%s", "net": %s, "nft_lines": %s}\n' \
        "$(date +%s)" "$exec_ms" "$l1" ${mem% *} ${mem#* } "$(psi cpu some)" "$(psi memory full)" "$(psi io full)" \
        "${dwait%% *}" "${dwait#* }" ${fan% *} ${fan#* } "$arx_wait" "$net" "$nft_lines" >> "$OUT/flight.jsonl"
    if [ $((tick % 2)) = 0 ]; then
        # memory.current incluye la caché de ficheros (recuperable): anon y el RSS del proceso dicen lo que es suyo
        cgm=/sys/fs/cgroup/system.slice/arx.service/memory.stat
        anon=$(awk '$1=="anon" {print $2}' "$cgm" 2>/dev/null); file=$(awk '$1=="file" {print $2}' "$cgm" 2>/dev/null)
        rss=""; [ -n "$pid" ] && [ "$pid" != 0 ] && rss=$(awk '/^VmRSS:/ {print $2 * 1024}' /proc/"$pid"/status 2>/dev/null)
        printf '{"ts": %s, "active": "%s", "cpu_ns": %s, "mem": %s, "restarts": %s, "anon": %s, "file": %s, "rss": %s}\n' \
            "$(date +%s)" "$(systemctl is-active arx)" \
            "$(systemctl show arx -p CPUUsageNSec --value | sed 's/[^0-9]//g; s/^$/0/')" \
            "$(systemctl show arx -p MemoryCurrent --value | sed 's/[^0-9]//g; s/^$/0/')" \
            "$(systemctl show arx -p NRestarts --value | sed 's/[^0-9]//g; s/^$/0/')" \
            "${anon:-null}" "${file:-null}" "${rss:-null}" >> "$OUT/samples.jsonl"
    fi
    tick=$((tick + 1))
    sleep 30
done
