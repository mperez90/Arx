#!/usr/bin/env bash
# rc8 · ransomware parado en milisegundos (punto 3 de Mauricio): cuántos ficheros del usuario se pierden con cada
# comportamiento de cifrador documentado (lab/ransom/emulator.py), en un servidor con el Arx de este árbol ya instalado
# y en marcha (arx-gate incluido). Datos de prueba en /srv/rlab (400 documentos válidos en 10 carpetas, de un usuario
# normal); los cebos se ponen al empezar cada modo; el cifrador corre como ese usuario.
#
#   ARX_HOST="-F cfg servidor" bash lab/ransom-ms-lab.sh                 # todos los modos
#   ARX_HOST="-F cfg servidor" bash lab/ransom-ms-lab.sh full newfile    # algunos
#
# Metas (plan de rc8): en ext4, con un cifrador que recorre en orden, 0 ficheros del usuario; en cualquier orden y
# sistema de ficheros, ≤ 3 por proceso. Solo en servidores de laboratorio: cifra de verdad lo que crea.
set -uo pipefail
cd "$(dirname "$0")/.."
: "${ARX_HOST:?ARX_HOST=\"opciones ssh destino\" (como root)}"
MODES=${*:-full head percent dot newfile rename threads perfile sorted slow}
D=/srv/rlab
h() { ssh $ARX_HOST "bash -c $(printf %q "$1")"; }
ssh $ARX_HOST "cat > /root/rlab-emu.py" < lab/ransom/emulator.py
h "id arxlab >/dev/null 2>&1 || useradd -m -s /bin/bash arxlab"
FS=$(h "mkdir -p $D && findmnt -no FSTYPE -T $D")
echo "▸ $(h 'hostname') · $(h 'arx --version') · $D en $FS"
PY_ARX="import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')"
RESULTS=()
for mode in $MODES; do
    h "pkill -9 -f rlab-emu 2>/dev/null; rm -rf $D; mkdir -p $D
       python3 - <<'PY'
import os, random, zipfile, io
D = '$D'
rng = random.Random(7)
def doc(ext):
    if ext == '.pdf':
        return b'%PDF-1.4\n' + os.urandom(0) + b'x' * rng.randint(4000, 30000) + b'\n%%EOF\n'
    if ext == '.docx':
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('word/document.xml', 'texto ' * rng.randint(500, 4000))
        return b.getvalue()
    if ext == '.jpg':
        return b'\xff\xd8\xff\xe0' + bytes(rng.randrange(256) for _ in range(rng.randint(4000, 20000)))
    if ext == '.png':
        return b'\x89PNG\r\n\x1a\n' + bytes(rng.randrange(256) for _ in range(rng.randint(4000, 20000)))
    return ('linea de texto ' * rng.randint(200, 2000)).encode()
for i in range(10):
    os.makedirs(f'{D}/carpeta{i}', exist_ok=True)
    for j in range(40):
        ext = rng.choice(['.pdf', '.docx', '.jpg', '.png', '.txt'])
        with open(f'{D}/carpeta{i}/documento{j}{ext}', 'wb') as f:
            f.write(doc(ext))
PY
       chown -R arxlab: $D
       python3 -c \"$PY_ARX; from arx.modules import ransomcanary as r; print(r.place(r.roots()))\" >/dev/null
       systemctl restart arx-gate; sleep 3
       find $D -type f ! -name '.!*' -exec sha256sum {} + | sort -k2 > /root/rlab-before.txt"
    T0=$(date +%s.%N)
    h "cd /tmp && (setsid sudo -u arxlab timeout 120 python3 /root/rlab-emu.py $mode $D </dev/null >/dev/null 2>&1 &)"
    # hasta que el cifrador esté parado (T) o haya terminado; como mucho 90 s
    STATE="corre"
    for _ in $(seq 1 90); do
        S=$(h "pids=\$(pgrep -u arxlab -f rlab-emu); [ -z \"\$pids\" ] && echo fin && exit
               for p in \$pids; do grep -q '^State:.*[Tt] (' /proc/\$p/status || { echo corre; exit; }; done; echo parado")
        if [ "$S" != "corre" ]; then STATE=$S; break; fi
        sleep 1
    done
    T1=$(date +%s.%N)
    sleep 3   # lo que un hilo tuviera en vuelo
    LOST=$(h "cd / && sha256sum -c /root/rlab-before.txt 2>/dev/null | grep -vc ': OK\$'")
    TOTAL=$(h "wc -l < /root/rlab-before.txt")
    CANARY=$(h "grep -c 'bait' /var/lib/arx/gate_events.jsonl 2>/dev/null || echo 0")
    SECS=$(python3 -c "print(round($T1 - $T0, 1))")
    RESULTS+=("$(printf '%-8s perdidos %3s de %s · %s a los %s s' "$mode" "$LOST" "$TOTAL" "$STATE" "$SECS")")
    echo "  ${RESULTS[-1]}"
    # dejar el siguiente limpio: lo contenido se suelta y se mata (la API de arx undo, sin palabra: es el lab)
    h "python3 -c \"$PY_ARX
from arx.modules import response
for u in response.undoable():
    if 'rlab' in str(u.get('detail')) or 'python3' in str(u.get('detail')) or 'emu' in str(u.get('detail')):
        response.undo(u['id'])\" >/dev/null 2>&1; pkill -9 -u arxlab 2>/dev/null; sleep 1; true"
done
echo "▸ resumen ($FS)"
printf '  %s\n' "${RESULTS[@]}"
