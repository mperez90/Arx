#!/usr/bin/env bash
# Vigía de quien lanza un laboratorio que instala Arx en el propio host (el ejecutor de la CI, una sesión SSH): corre en su
# propia unidad, fuera del árbol del laboratorio, y mira cada 5 s si los antepasados del que lo lanzó siguen en marcha y si
# el host llega a la red. Si no, apunta qué había (incidentes de Arx, procesos, reglas de red) y los pone en marcha otra
# vez, para que el laboratorio pueda contar lo que pasó en vez de quedarse mudo.
#   sudo bash lab/host-watch.sh start DIR     antes de instalar Arx
#   sudo bash lab/host-watch.sh report DIR    al final: enseña lo apuntado; sale con 1 si hubo algo
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "hace falta root" >&2; exit 2; }
OUT=${2:?falta el directorio}

ancestors() {   # los antepasados de este proceso, sin el 1
    local p=$PPID
    while [ "${p:-1}" -gt 1 ] 2>/dev/null; do
        echo "$p"
        p=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
    done
}

watch() {
    local pids cg p st why down=0 n=0 T0; T0=$(date +%s)
    mapfile -t pids < "$OUT/pids"
    while sleep 5; do
        why=""
        for p in "${pids[@]}"; do
            [ -d "/proc/$p" ] || continue          # los de este paso acaban con él
            st=$(awk '/^State:/{print $2}' "/proc/$p/status" 2>/dev/null)
            [ "$st" = T ] && why="$why pid $p parado;"
            cg=$(sed -n 's/^0:://p' "/proc/$p/cgroup" 2>/dev/null)
            while [ -n "$cg" ] && [ "$cg" != / ]; do
                [ "$(cat "/sys/fs/cgroup$cg/cgroup.freeze" 2>/dev/null)" = 1 ] && why="$why $cg congelado;"
                cg=$(dirname "$cg")
            done
        done
        if curl -sS -o /dev/null -m 8 https://api.github.com/zen 2>"$OUT/curl"; then down=0; else
            down=$((down + 1)); [ "$down" -ge 6 ] && why="$why sin red: $(tail -c 200 "$OUT/curl");"; fi
        [ -n "$why" ] || continue
        n=$((n + 1)); [ "$n" -le 20 ] || continue
        { echo "══ $(date -u +%T)$why"
          if [ "$n" -le 3 ]; then
              tail -n 12 /var/lib/arx/incidents.jsonl 2>/dev/null | cut -c1-3000
              ps -eo pid,ppid,stat,user,comm,args --forest | cut -c1-180 | tail -n 70
              nft list table inet arx 2>/dev/null | head -60
              journalctl -u arx -u arx-gate --since "@$T0" -o cat -n 40 --no-pager
          fi; } >> "$OUT/watch.log" 2>&1
        for p in "${pids[@]}"; do
            cg=$(sed -n 's/^0:://p' "/proc/$p/cgroup" 2>/dev/null)
            while [ -n "$cg" ] && [ "$cg" != / ]; do
                [ "$(cat "/sys/fs/cgroup$cg/cgroup.freeze" 2>/dev/null)" = 1 ] && echo 0 > "/sys/fs/cgroup$cg/cgroup.freeze"
                cg=$(dirname "$cg")
            done
            kill -CONT "$p" 2>/dev/null
        done
        [ "$down" -ge 6 ] && { nft delete table inet arx 2>/dev/null; down=0; }
    done
}

case ${1:-} in
    start)
        mkdir -p "$OUT"; chmod 700 "$OUT"; : > "$OUT/watch.log"
        ancestors > "$OUT/pids"
        [ -s "$OUT/pids" ] || { echo "sin antepasados que vigilar" >&2; exit 2; }
        systemd-run -q --collect --unit arxlab-watch bash "$(readlink -f "$0")" watch "$OUT" ;;
    watch) watch ;;
    report)
        systemctl is-active -q arxlab-watch || { echo "el vigía no llegó al final" >&2; exit 1; }   # testigo
        systemctl stop arxlab-watch
        if [ -s "$OUT/watch.log" ]; then cat "$OUT/watch.log"; echo "✗ quien lanzó el laboratorio dejó de correr o se quedó sin red"; exit 1; fi
        echo "✓ $(wc -l < "$OUT/pids") antepasados en marcha todo el tiempo, y con red" ;;
    *) sed -n 2,9p "$0" >&2; exit 2 ;;
esac
