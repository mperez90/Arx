#!/usr/bin/env bash
# rc8 · los cebos contra ransomware sin falsos positivos: lo que un servidor hace a diario con sus datos, con los cebos
# puestos y Arx en marcha (--enforce). Ningún proceso puede quedar parado ni salir un aviso de ransomware.
#
#   ARX_HOST="-F cfg servidor" bash lab/ransom-fp-lab.sh
#
# Copias de seguridad que leen los cebos con todo lo demás y escriben su repositorio cifrado en otra carpeta de datos
# (restic, borg), copias en claro (rsync, tar), lectores (grep -r, find -exec sha256sum), git sobre una carpeta de
# documentos (objetos comprimidos) y una base de datos SQLite escribiendo en /srv. Solo en servidores de laboratorio.
set -uo pipefail
cd "$(dirname "$0")/.."
: "${ARX_HOST:?ARX_HOST=\"opciones ssh destino\" (como root)}"
D=/srv/rlab
B=/srv/backup
h() { ssh $ARX_HOST "bash -c $(printf %q "$1")"; }
ssh $ARX_HOST "cat > /root/rlab-data.py" < lab/ransom/dataset.py
PY=$(h 'for p in python3.14 python3.13 python3.12 python3.11 python3.10; do command -v $p && exit; done')
PY_ARX="import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')"
echo "▸ $(h 'hostname') · $(h 'arx --version')"
h "if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq restic borgbackup rsync git sqlite3
   else dnf -y -q install epel-release && dnf -y -q install restic borgbackup rsync git sqlite; fi >/dev/null 2>&1
   id arxlab >/dev/null 2>&1 || useradd -m -s /bin/bash arxlab
   mountpoint -q $D && umount $D; rm -rf $D $B; mkdir -p $D $B; $PY /root/rlab-data.py $D; chown -R arxlab: $D $B
   $PY -c \"$PY_ARX; from arx.modules import ransomcanary as r; print(r.place(r.roots()))\"
   systemctl restart arx-gate; sleep 3"
SINCE=$(h "date +%s")
run() {   # nombre, órdenes (como arxlab)
    local t0 t1
    t0=$(date +%s.%N)
    h "cd /tmp && sudo -u arxlab -H bash -c $(printf %q "$2") >/tmp/rlab-fp-$1.log 2>&1; echo \$? > /tmp/rlab-fp-$1.rc" &
    local pid=$!
    for _ in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        # ¿alguno de arxlab parado (T)? Eso sería un falso positivo
        if [ -n "$(h "ps -u arxlab -o stat= | grep -m1 '^T'")" ]; then echo "  ✗ $1: Arx lo paró"; break; fi
        sleep 1
    done
    wait $pid 2>/dev/null
    t1=$(date +%s.%N)
    echo "  $1: salida $(h "cat /tmp/rlab-fp-$1.rc 2>/dev/null || echo ?") · $(python3 -c "print(round($t1 - $t0, 1))") s"
}
run grep     "grep -rIl factura $D >/dev/null; grep -rl documento $D >/dev/null; true"
run sha256   "find $D -type f -exec sha256sum {} + >/dev/null"
run tar      "tar czf $B/rlab.tgz -C /srv rlab"
run rsync    "rsync -a $D/ $B/copia/"
run restic   "export RESTIC_PASSWORD=lab-solo; restic init -q --repo $B/restic && restic backup -q --repo $B/restic $D"
run borg     "export BORG_PASSPHRASE=lab-solo BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes;
              borg init -e repokey $B/borg && borg create $B/borg::uno $D"
run git      "cd $D && git init -q && git add -A && git -c user.email=lab@lab -c user.name=lab commit -qm datos"
run sqlite   "$PY -c \"
import sqlite3, os
db = sqlite3.connect('$D/app.db')
db.execute('create table if not exists t (k integer primary key, v blob)')
for i in range(3000):
    db.execute('insert into t (v) values (?)', (os.urandom(256),))
    if i % 50 == 0:
        db.commit()
db.commit()\""
run office   "$PY -c \"
import os, zipfile, glob
for p in sorted(glob.glob('$D/carpeta1/*.docx'))[:20]:   # guardar de nuevo documentos (un editor)
    with zipfile.ZipFile(p + '.tmp', 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('word/document.xml', 'texto editado ' * 2000)
    os.replace(p + '.tmp', p)\""
sleep 5
echo "▸ avisos de ransomware desde el comienzo (deben ser 0):"
h "$PY -c \"$PY_ARX
import json
n = 0
for line in open('/var/lib/arx/incidents.jsonl'):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get('kind') == 'incident' and e.get('finding_kind') == 'ransomware':
        from datetime import datetime
        if datetime.fromisoformat(e['at']).timestamp() >= $SINCE:
            n += 1
            print('   ', e.get('detail'))
print('  ', n)\""
h "ps -u arxlab -o pid=,stat=,cmd= | awk '\$2 ~ /^T/' | head; true"
h "pkill -9 -u arxlab 2>/dev/null; true"
