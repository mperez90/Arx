#!/usr/bin/env bash
# Vigía de quien lanza un laboratorio que instala Arx en el propio host (el ejecutor de la CI, una sesión SSH): corre en su
# propia unidad, fuera del árbol del laboratorio (lab/host_watch.py), y mira si los antepasados del que lo lanzó siguen en
# marcha, si ejecutar un programa sigue terminando y si el host llega a la red. Si no, apunta qué había (dónde espera cada
# hilo, incidentes de Arx, procesos, reglas de red) y lo pone todo en marcha otra vez, para que el laboratorio pueda
# contar lo que pasó en vez de quedarse mudo.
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

case ${1:-} in
    start)
        mkdir -p "$OUT"; chmod 700 "$OUT"; : > "$OUT/watch.log"
        ancestors > "$OUT/pids"
        [ -s "$OUT/pids" ] || { echo "sin antepasados que vigilar" >&2; exit 2; }
        systemd-run -q --collect --unit arxlab-watch \
            python3 -I "$(dirname "$(readlink -f "$0")")/host_watch.py" "$OUT" ;;
    report)
        systemctl is-active -q arxlab-watch || { echo "el vigía no llegó al final" >&2; exit 1; }   # testigo
        sleep 25      # lo que tarda el vigía en notar que el host se quedó esperando al acabar el laboratorio
        systemctl stop arxlab-watch
        if [ -s "$OUT/watch.log" ]; then cat "$OUT/watch.log"; echo "✗ quien lanzó el laboratorio dejó de correr o se quedó sin red"; exit 1; fi
        echo "✓ $(wc -l < "$OUT/pids") antepasados en marcha todo el tiempo, y con red" ;;
    *) sed -n 2,10p "$0" >&2; exit 2 ;;
esac
