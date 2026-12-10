#!/usr/bin/env bash
# rc8 · ransomware parado en milisegundos (punto 3 de Mauricio): cuántos ficheros del usuario se pierden con cada
# comportamiento de cifrador documentado (lab/ransom/emulator.py), en un servidor con el Arx de este árbol ya instalado
# y en marcha (arx-gate incluido). Datos de prueba en /srv/rlab (400 documentos válidos en 10 carpetas, de un usuario
# normal); los cebos se ponen al empezar cada modo; el cifrador corre como ese usuario.
#
#   ARX_HOST="-F cfg servidor" bash lab/ransom-ms-lab.sh                 # todos los modos
#   ARX_HOST="-F cfg servidor" bash lab/ransom-ms-lab.sh full newfile    # algunos
#   RLAB_FS=xfs ARX_HOST=… bash lab/ransom-ms-lab.sh                       # en un XFS (o btrfs) de 1 GB en loop
#                                                                           # montado en /srv/rlab, como un disco
#                                                                           # de datos aparte
#
# Metas (plan de rc8): en ext4, con un cifrador que recorre en orden, 0 ficheros del usuario; en cualquier orden y
# sistema de ficheros, ≤ 3 por proceso. Solo en servidores de laboratorio: cifra de verdad lo que crea.
set -uo pipefail
cd "$(dirname "$0")/.."
: "${ARX_HOST:?ARX_HOST=\"opciones ssh destino\" (como root)}"
MODES=${*:-full head percent dot newfile rename threads perfile sorted slow}
D=/srv/rlab
h() { ssh $ARX_HOST "bash -c $(printf %q "$1")"; }
ssh $ARX_HOST "cat > /usr/local/lib/rlab-emu.py && chmod 755 /usr/local/lib/rlab-emu.py" < lab/ransom/emulator.py
ssh $ARX_HOST "cat > /root/rlab-data.py" < lab/ransom/dataset.py
h "id arxlab >/dev/null 2>&1 || useradd -m -s /bin/bash arxlab"
h "mountpoint -q $D && umount $D; true"
if [ -n "${RLAB_FS:-}" ]; then
    h "set -e; command -v mkfs.$RLAB_FS >/dev/null || { (apt-get install -y -qq xfsprogs btrfs-progs || dnf -y -q install xfsprogs) >/dev/null 2>&1; }
       truncate -s 1G /var/tmp/rlab-$RLAB_FS.img; mkfs.$RLAB_FS -q -f /var/tmp/rlab-$RLAB_FS.img >/dev/null 2>&1 || mkfs.$RLAB_FS -f /var/tmp/rlab-$RLAB_FS.img >/dev/null
       mkdir -p $D; mount -o loop /var/tmp/rlab-$RLAB_FS.img $D
       systemctl restart arx; sleep 8"   # el vigía marca el disco nuevo al arrancar (si no, a los 5 min)
fi
FS=$(h "mkdir -p $D && findmnt -no FSTYPE -T $D")
# el Python de Arx (≥ 3.10: en EL9 el python3 de sistema es 3.9), también para el cifrador y los datos
PY=$(h 'for p in python3.14 python3.13 python3.12 python3.11 python3.10; do command -v $p && exit; done')
EMU="^[^ ]*python[0-9.]* /usr/local/lib/[r]lab-emu"   # los procesos del cifrador (no el timeout que lo lanza)
echo "▸ $(h 'hostname') · $(h 'arx --version') · $D en $FS"
PY_ARX="import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')"
RESULTS=()
for mode in $MODES; do
    # la contención de la ronda anterior bloquea la cuenta del cifrador (lo correcto): el lab la desbloquea
    h "$PY -c \"$PY_ARX; from arx.modules import response; response.unlock_account('arxlab')\" >/dev/null 2>&1
       usermod -U -e '' arxlab 2>/dev/null; true"
    h "pkill -9 -f '[r]lab-emu' 2>/dev/null; rm -rf $D/* $D/.[!.]*; mkdir -p $D; $PY /root/rlab-data.py $D
       chown -R arxlab: $D
       $PY -c \"$PY_ARX; from arx.modules import ransomcanary as r; print(r.place(r.roots()))\" >/dev/null
       systemctl restart arx-gate; sleep 3
       find $D -type f ! -name '.!*' -exec sha256sum {} + | sort -k2 > /root/rlab-before.txt"
    T0=$(date +%s.%N)
    # en un scope de su cuenta (user-<uid>.slice/run-….scope), como un cifrador que corre en la sesión de esa persona
    # (su -l desde la sesión de root no crea otra: seguiría en la de root)
    # (todo en segundo plano y sin la salida de la sesión: si no, ssh espera; -k: timeout mata aunque esté parado)
    h "(cd /tmp && U=\$(id -u arxlab) && systemd-run --quiet --scope --uid=arxlab --slice=user-\$U.slice \
       --unit=run-rlab-$mode-\$RANDOM setsid timeout -k 5 120 $PY /usr/local/lib/rlab-emu.py $mode $D) \
       </dev/null >/dev/null 2>&1 &"
    # que haya arrancado (systemd-run y setsid tardan un momento) y luego hasta que esté parado (T) o termine; 90 s
    if ! h "for i in \$(seq 1 80); do pgrep -u arxlab -f '$EMU' >/dev/null && exit 0; sleep 0.1; done; exit 1"; then
        RESULTS+=("$(printf '%-8s el cifrador no arrancó (la medida no vale)' "$mode")"); echo "  ${RESULTS[${#RESULTS[@]}-1]}"
        continue
    fi
    h "p=\$(pgrep -u arxlab -f '$EMU' | head -1); echo \"  (cgroup del cifrador: \$(cut -d: -f3 /proc/\$p/cgroup))\""
    STATE="corre"
    for _ in $(seq 1 90); do
        # los python3 del cifrador (no el timeout que lo lanzó): parado = alguno en T y ninguno en R/D (el padre de
        # «perfile» espera a su hijo en S)
        S=$(h "pids=\$(pgrep -u arxlab -f '$EMU'); [ -z \"\$pids\" ] && echo fin && exit
               st=\$(for p in \$pids; do sed -n 's/^State:\t\(.\).*/\1/p' /proc/\$p/status; done | sort -u | tr -d '\n')
               case \$st in *R*|*D*) echo corre;; *T*|*t*) echo parado;; *) echo corre;; esac")
        if [ "$S" != "corre" ]; then STATE=$S; break; fi
        sleep 1
    done
    T1=$(date +%s.%N)
    sleep 3   # lo que un hilo tuviera en vuelo
    LOST=$(h "cd / && sha256sum -c /root/rlab-before.txt 2>/dev/null | grep -vc ': OK\$'")
    # los perdidos con su hora (para ver qué pasó antes y después de pararlo)
    h "cd / && sha256sum -c /root/rlab-before.txt 2>/dev/null | grep -v ': OK\$' | cut -d: -f1 |
       while read -r f; do g=\$(ls -d \"\$f\"* 2>/dev/null | head -1); echo \"\$(stat -c %y \"\$g\" 2>/dev/null) \$f\"; done |
       sort > /root/rlab-lost-$mode.txt"
    TOTAL=$(h "wc -l < /root/rlab-before.txt")
    SECS=$(python3 -c "print(round($T1 - $T0, 1))")
    EXTRA=""
    if [ -n "${KBRAKE_CHECK:-}" ] && [ "$STATE" = parado ]; then
        # rc9 (freno del núcleo): un cómplice lo reanuda; con el freno no debe perder ni un fichero más
        h "cgs=\$(for p in \$(pgrep -u arxlab -f '$EMU'); do cut -d: -f3 /proc/\$p/cgroup; done | sort -u)
           for c in \$cgs; do [ -w /sys/fs/cgroup\$c/cgroup.freeze ] && echo 0 > /sys/fs/cgroup\$c/cgroup.freeze; done
           pkill -CONT -u arxlab 2>/dev/null; sleep 4"
        AFTER=$(h "cd / && sha256sum -c /root/rlab-before.txt 2>/dev/null | grep -vc ': OK\$'")
        DEN=$(h "$PY -c \"import json; print(json.load(open('/var/lib/arx/gate_state.json')).get('brake', {}).get('denied', '?'))\"")
        EXTRA=" · reanudado por un cómplice: $((AFTER - LOST)) más (escrituras negadas: $DEN)"
    fi
    RESULTS+=("$(printf '%-8s perdidos %3s de %s · %s a los %s s%s' "$mode" "$LOST" "$TOTAL" "$STATE" "$SECS" "$EXTRA")")
    echo "  ${RESULTS[${#RESULTS[@]}-1]}"
    # dejar el siguiente limpio: primero se mata (deshacer la contención lo reanudaría) y luego se deshace lo contenido
    # (la API de arx undo, sin palabra: es el lab)
    h "pkill -9 -u arxlab 2>/dev/null; sleep 1; $PY -c \"$PY_ARX
from arx.modules import response
for u in response.undoable():
    if 'rlab' in str(u.get('detail')) or 'python3' in str(u.get('detail')) or 'emu' in str(u.get('detail')):
        response.undo(u['id'])\" >/dev/null 2>&1; pkill -9 -u arxlab 2>/dev/null; true"
done
echo "▸ resumen ($FS)"
printf '  %s\n' "${RESULTS[@]}"
[ -n "${RLAB_FS:-}" ] && h "umount $D; rm -f /var/tmp/rlab-$RLAB_FS.img; systemctl restart arx"
true
