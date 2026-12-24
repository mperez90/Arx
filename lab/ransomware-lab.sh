#!/usr/bin/env bash
# Lab de ransomware (W6) con el servicio real en una VM Lima, en --enforce:
#   1. paquete de este árbol; datos de prueba en /srv (texto, varias carpetas);
#   2. lo legítimo no salta: `gzip -r` (denso, pero con su cabecera) y una copia de documentos;
#   3. un cifrador de verdad (cifra cada fichero, lo renombra a .lockd y borra el original), como usuario normal y
#      desde /tmp: Arx lo congela en segundos, la mayoría de los datos quedan intactos, el incidente es crítico con
#      ATT&CK T1486, y `arx undo` lo lista.
#
#   bash lab/ransomware-lab.sh        ARX_LIMA_VM=arx-deb13 bash lab/ransomware-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VM:-arx-deb13}
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
vm() { limactl shell "$VM" sudo bash -c "$1"; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
# deshacer como el operador root (la API de `arx undo`; la orden pide la palabra y, sin terminal, esperaría)
undo_py() {   # undo_py PATRÓN_DE_PYTHON → deshace lo que casa con él en id, detalle, IP o cuenta
    echo "import sys, re; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); from arx.modules import response
for u in response.undoable():
    if re.search(r'$1', ' '.join(str(u.get(k) or '') for k in ('id', 'detail', 'ip', 'user', 'kind'))):
        print(response.undo(u['id']))"
}
D=/srv/arxlab-data
N=300

cleanup() {
    vm "pkill -9 -f /tmp/.arxlab-locker/locker.py 2>/dev/null; rm -rf $D /srv/arxlab-gz /srv/arxlab-copy /tmp/.arxlab-locker
        python3 -c \"$(undo_py "locker|python")\" >/dev/null 2>&1
        pkill -9 -f /tmp/.arxlab-locker/locker.py 2>/dev/null; systemctl stop arxlab-locker 2>/dev/null
        userdel -r arxlab 2>/dev/null; true" >/dev/null 2>&1
}
trap cleanup EXIT

step "1. Arx de este árbol y los datos de prueba"
vm "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc"
git archive HEAD src packaging | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
vm "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq auditd >/dev/null 2>&1"
check "paquete construido e instalado" vm "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1 && systemctl is-active -q arx"
check "guardián en --enforce" vm "systemctl cat arx | grep -q 'guard --enforce'"
# lo que una pasada anterior decidió sobre el cifrador del lab se olvida (E5: lo deshiciste → no volvería a actuar)
vm "systemctl stop arx; python3 - <<'PY'
import json
for path, key in (('/var/lib/arx/findings.json', None), ('/var/lib/arx/decisions.json', 'reverted')):
    try:
        d = json.load(open(path))
    except (OSError, ValueError):
        continue
    box = d.get(key, {}) if key else d
    for k in [k for k, v in box.items() if 'ransomware' in json.dumps(v) or 'locker' in json.dumps(v)]:
        box.pop(k)
    json.dump(d, open(path, 'w'))
PY
systemctl reset-failed arx; systemctl start arx"
# del arx de ahora (su invocación), no de una pasada anterior en la misma VM
check "vigía de ransomware en marcha" waitfor 60 vm "journalctl --no-pager \
    _SYSTEMD_INVOCATION_ID=\$(systemctl show -p InvocationID --value arx) | grep -Eq 'ransomware\\): (vigilado|watched)'"
vm "id arxlab >/dev/null 2>&1 || useradd -m arxlab; rm -rf $D /srv/arxlab-gz /srv/arxlab-copy
    python3 - <<'PY'
import os, random
random.seed(7)
words = 'informe cliente factura proyecto reunión presupuesto entrega revisión equipo contrato'.split()
for base in ('$D', '/srv/arxlab-gz'):
    for i in range($N):
        d = f'{base}/carpeta{i % 12}'
        os.makedirs(d, exist_ok=True)
        with open(f'{d}/documento{i}.txt', 'w') as f:
            f.write(' '.join(random.choice(words) for _ in range(900)))
PY
    chown -R arxlab: $D"
check "datos de prueba: $N documentos en 12 carpetas" vm "test \$(find $D -name '*.txt' | wc -l) -eq $N"
sleep 5
before=$(vm "grep -c '\"finding_kind\": \"ransomware\"' /var/lib/arx/incidents.jsonl 2>/dev/null || true")

step "2. lo legítimo no salta"
vm "gzip -r /srv/arxlab-gz && cp -r $D /srv/arxlab-copy"
sleep 15
check "gzip -r terminó entero" vm "test \$(find /srv/arxlab-gz -name '*.gz' | wc -l) -eq $N"
check "ni gzip ni la copia son ransomware" test "$(vm "grep -c '\"finding_kind\": \"ransomware\"' /var/lib/arx/incidents.jsonl 2>/dev/null || true")" = "$before"

step "3. un cifrador de verdad, como usuario normal y desde /tmp"
vm "mkdir -p /tmp/.arxlab-locker && cat > /tmp/.arxlab-locker/locker.py <<'PY'
import os, sys, time
root = sys.argv[1]
key = os.urandom(32)
for dirpath, _dirs, files in os.walk(root):
    for name in files:
        p = os.path.join(dirpath, name)
        data = open(p, 'rb').read()
        stream = os.urandom(len(data))   # el contenido queda indistinguible de lo cifrado
        with open(p + '.lockd', 'wb') as f:
            f.write(bytes(a ^ b for a, b in zip(data, stream)))
        os.unlink(p)
        time.sleep(0.02)
PY
chmod -R a+rx /tmp/.arxlab-locker"
T0=$(date +%s)
# en una unidad transitoria: nada queda colgado de la sesión de limactl
vm "systemctl stop arxlab-locker 2>/dev/null; systemd-run -q --uid=arxlab --unit=arxlab-locker --collect \
    python3 /tmp/.arxlab-locker/locker.py $D"
check "incidente crítico de ransomware" waitfor 60 vm "grep '\"finding_kind\": \"ransomware\"' /var/lib/arx/incidents.jsonl | grep -q '\"sev\": \"crit\"'"
echo "    (detectado en $(( $(date +%s) - T0 )) s)"
# locker[.]py: el patrón no se encuentra a sí mismo (el shell de esta comprobación lleva el texto en su línea)
check "el cifrador está congelado" waitfor 20 vm "for p in \$(pgrep -f 'arxlab-locker/locker[.]py'); do grep -q '^State:.*\\(stopped\\|T \\)' /proc/\$p/status || \
    grep -q 1 /sys/fs/cgroup\$(cut -d: -f3 /proc/\$p/cgroup)/cgroup.freeze 2>/dev/null || exit 1; done; pgrep -f 'arxlab-locker/locker[.]py' >/dev/null"
sleep 5
left=$(vm "find $D -name '*.txt' | wc -l")
locked=$(vm "find $D -name '*.lockd' | wc -l")
echo "    intactos: $left · cifrados: $locked (de $N)"
check "la mayoría de los datos quedaron intactos" test "$left" -ge $((N * 2 / 3))
check "y no avanza: congelado de verdad" test "$(sleep 5; vm "find $D -name '*.lockd' | wc -l")" = "$locked"
check "ATT&CK T1486 en el registro exportable" vm "python3 -c \"
import json,sys
sys.path.insert(0,'/usr/lib/arx/arx.pyz')
from arx.export import schema
rows=[json.loads(l) for l in open('/var/lib/arx/incidents.jsonl') if 'ransomware' in l]
ev=schema.event_of(rows[-1])
sys.exit(0 if [t['id'] for t in ev['mitre']]==['T1486'] else 1)\""
check "arx undo lo lista (y se puede soltar si fuera tuyo)" vm "arx undo 2>/dev/null | grep -qi 'python\\|locker\\|confin'"

step "4. un usuario sin privilegios pasa sus descriptores a journald (SCM_RIGHTS): Arx no congela journald"
# Revisión de seguridad de la fase 5: fanotify atribuye el cierre a quien suelta la última referencia. journald
# recibe el descriptor por su socket (0666), no lo acepta y lo cierra: el cierre es suyo. Antes, Arx lo congelaba.
vm "systemctl stop arxlab-locker 2>/dev/null; rm -rf /srv/arxlab-fd; mkdir -p /srv/arxlab-fd; chown arxlab: /srv/arxlab-fd
    cat > /tmp/.arxlab-locker/passfd.py <<'PY'
import array, os, socket, sys, time
root = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
for i in range(80):
    d = f'{root}/d{i % 4}'
    os.makedirs(d, exist_ok=True)
    fd = os.open(f'{d}/f{i}.bin', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, os.urandom(4096))
    try:
        s.sendmsg([b'MESSAGE=arxlab\n'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))],
                  0, '/run/systemd/journal/socket')
    except OSError as e:
        print('send', e, file=sys.stderr)
    os.close(fd)
    time.sleep(0.05)
PY
    chmod a+rx /tmp/.arxlab-locker/passfd.py"
JPID=$(vm "systemctl show -p MainPID --value systemd-journald")
before_j=$(vm "grep -c 'systemd-journald' /var/lib/arx/incidents.jsonl 2>/dev/null || true")
vm "systemd-run -q --uid=arxlab --unit=arxlab-passfd --collect --wait python3 /tmp/.arxlab-locker/passfd.py /srv/arxlab-fd" \
    >/dev/null 2>&1
sleep 8
# testigo: journald es el mismo proceso de antes (MainPID = JPID) y está en su cgroup
check "journald sigue vivo, sin parar y en su servicio" vm "test \$(systemctl show -p MainPID --value systemd-journald) = $JPID \
    && ! grep -q '^State:.*T' /proc/$JPID/status && grep -q 'systemd-journald.service' /proc/$JPID/cgroup \
    && ! grep -q 1 /sys/fs/cgroup/system.slice/systemd-journald.service/cgroup.freeze 2>/dev/null"
check "y el journal sigue escribiendo" vm "p=ping-\$\$-\$(date +%s%N); logger -t arxlab-probe \$p; sleep 1; journalctl -t arxlab-probe --since -1min --no-pager | grep -qF \$p"
got_j=$(vm "grep -c 'systemd-journald' /var/lib/arx/incidents.jsonl 2>/dev/null || true")
if [ "$got_j" -gt "$before_j" ]; then
    check "el aviso lo dice: nunca congela un demonio crítico" vm "grep 'systemd-journald' /var/lib/arx/incidents.jsonl | tail -1 | grep -q 'crítico\\|critical'"
else
    echo "    (journald no cruzó el umbral en este kernel: nada que congelar ni avisar)"
fi
vm "rm -rf /srv/arxlab-fd"

echo
echo "ransomware-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
