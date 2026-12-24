#!/usr/bin/env bash
# Lab de F18.4: librerías inyectadas y ficheros sensibles, en un kernel real.
#  · acme-lib (python) carga una librería nueva: de un paquete, se aprende sin ruido; en /dev/shm, alerta
#    crítica y el servicio se queda sin salida (sigue en pie).
#  · acme-read abre su clave TLS mientras se le observa; después abre /etc/shadow: el servicio se queda sin
#    salida y se avisa. Un usuario que lee shadow desde su sesión no cuenta.
#   bash lab/files-lab.sh            ARX_LIMA_VICTIM=arx-deb13 bash lab/files-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-arx-victim}
WORD=palabra-del-lab
FAILED=0

step() { echo; echo "══ $1 ══"; }
pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAILED=1; }
v() { limactl shell "$VM" sudo "$@"; }
# testigo: la VM contesta y el registro de incidentes está y se lee: «no lo dice» solo vale así
not_in_incidents() { v test -r /var/lib/arx/incidents.jsonl || return 1; ! v grep -q -- "$1" /var/lib/arx/incidents.jsonl; }
# testigo: nft lista el conjunto (si no, «no está» no dice nada)
not_in_set() { local s; s=$(v nft list set inet arx "$1") || return 1; ! grep -q -- "$2" <<<"$s"; }
check() { local d="$1"; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
wait_for() { local n="$1"; shift; local i; for i in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
incident() { local out; out=$(v cat /var/lib/arx/incidents.jsonl 2>/dev/null); grep -q "$1" <<<"$out"; }
no_incident() { ! incident "$1"; }
confined() { local out; out=$(v nft list set inet arx confined2 2>/dev/null); grep -q "\"system.slice/$1\"" <<<"$out"; }
flag() { v sh -c "echo '$2' > /tmp/acme-$1-flag"; }
mapped() { local out; out=$(v sh -c "grep -c '$2' /proc/\$(systemctl show -p MainPID --value acme-$1)/maps"); test "${out:-0}" -gt 0; }

limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1

step "víctima limpia, Arx y dos servicios python"
v bash -c 'systemctl disable --now arx arx-firewall acme-lib acme-read 2>/dev/null; pkill -9 -f "[a]rx.pyz"
  apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
  rm -rf /etc/arx /var/lib/arx /tmp/arxsrc /opt/acme-py /tmp/acme-*-flag /dev/shm/evil.so /etc/ssl/private/acme-lab.key \
    /etc/systemd/system/acme-lib.service /etc/systemd/system/acme-read.service \
    /etc/systemd/system/*.service.d/9[01]-arx-*.conf /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer
  grep -lsE "inet:arx:|inet arx confined" /etc/systemd/system.control/*.service.d/*.conf | xargs -r rm -f
  nft delete table inet arx 2>/dev/null; systemctl daemon-reload
  export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables python3 auditd >/dev/null
  systemctl enable --now auditd >/dev/null 2>&1'
v bash -c "mkdir -p /tmp/arxsrc && cp -r $PWD/src $PWD/packaging /tmp/arxsrc/ && cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && dpkg -i ./dist/arx_all.deb >/dev/null 2>&1"
check "Arx instalado" v arx --version
v bash -s <<'PREP'
mkdir -p /opt/acme-py /etc/ssl/private
umask 077; echo "clave de laboratorio" > /etc/ssl/private/acme-lab.key
cat > /opt/acme-py/lib.py <<'PY'
import ctypes, os, time
while True:
    flag = open("/tmp/acme-lib-flag").read().strip() if os.path.exists("/tmp/acme-lib-flag") else ""
    if flag == "pkg":
        ctypes.CDLL("libbz2.so.1.0")
    elif flag == "evil":
        ctypes.CDLL("/dev/shm/evil.so")
    time.sleep(2)
PY
cat > /opt/acme-py/read.py <<'PY'
import os, time
while True:
    flag = open("/tmp/acme-read-flag").read().strip() if os.path.exists("/tmp/acme-read-flag") else ""
    open("/etc/shadow" if flag == "shadow" else "/etc/ssl/private/acme-lab.key").read()
    time.sleep(3)
PY
for s in lib read; do
  printf "[Service]\nExecStart=/usr/bin/python3 /opt/acme-py/$s.py\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/acme-$s.service
done
systemctl daemon-reload; systemctl enable --now acme-lib acme-read >/dev/null 2>&1
PREP
printf '%s\n' "en" "" "" "" "$WORD" "$WORD" "" "" "1" "" "core" "" "" "high" "block" | v arx setup >/dev/null 2>&1
v bash -c 'arx recon >/dev/null; arx learn >/dev/null; arx learn >/dev/null; arx learn --seal >/dev/null'
v python3 -c "import json; p = '/etc/arx/config.json'; c = json.load(open(p)); c.update(profile_observe_days=0.003, profile_jitter_days=0); json.dump(c, open(p, 'w'))"
v arx service install --enforce >/dev/null 2>&1
check "Arx en guardia con --enforce" v systemctl is-active -q arx
# lo de esta invocación de arx, no lo que dijo otra anterior
files_on() { local out; out=$(v sh -c 'journalctl --no-pager _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value arx)'); grep -q "sensitive files: full" <<<"$out"; }
check "cobertura fanotify completa de los ficheros sensibles" wait_for 20 files_on
learned() { v python3 -c "import json, sys; s = json.load(open('/var/lib/arx/profiles.json'))['subjects']
sys.exit(0 if '/etc/ssl/private/acme-lab.key' in s.get('system.slice/acme-read.service', {}).get('reads', []) else 1)"; }
check "aprende que acme-read abre su clave TLS" wait_for 120 learned
watching() { v python3 -c "import json, sys; s = json.load(open('/var/lib/arx/profiles.json'))['subjects']
sys.exit(0 if all(s.get(f'system.slice/acme-{n}.service', {}).get('status') == 'watching' for n in ('lib', 'read')) else 1)"; }
check "y los dos pasan a vigilados" wait_for 420 watching

step "librerías"
flag lib pkg
check "precondición: la librería de paquete está cargada" wait_for 30 mapped lib libbz2
sleep 70
check "una librería nueva de un paquete no avisa" no_incident "acme-lib.service loaded"
check "ni lo confina" not_in_set confined2 acme-lib
v sh -c 'cp "$(readlink -f $(ls /usr/lib/*/libz.so.1 /lib/*/libz.so.1 2>/dev/null | head -1))" /dev/shm/evil.so'
flag lib evil
check "precondición: /dev/shm/evil.so está cargada" wait_for 30 mapped lib /dev/shm/evil.so
check "una librería en /dev/shm: alerta crítica" wait_for 90 incident "acme-lib.service loaded /dev/shm/evil.so"
check "y el servicio se queda sin salida" wait_for 30 confined acme-lib.service
check "pero sigue en pie" v systemctl is-active -q acme-lib

step "ficheros sensibles"
v cat /etc/shadow > /dev/null   # un usuario desde su sesión: no es un servicio
flag read shadow
check "acme-read abre /etc/shadow: se avisa" wait_for 60 incident "acme-read.service opened /etc/shadow"
check "y el servicio se queda sin salida" wait_for 30 confined acme-read.service
check "pero sigue en pie" v systemctl is-active -q acme-read
check "la sesión del usuario que leyó shadow no cuenta" not_in_incidents 'session.*opened /etc/shadow'

step "SUID fuera del sistema de ficheros raíz (B49)"
# Un ext4 propio, montado sin nosuid: un SUID ahí da privilegios y antes el barrido (find / -xdev) no lo miraba.
v bash -c 'umount /mnt/arx-b49 2>/dev/null; rm -f /var/tmp/arx-b49.img; truncate -s 24M /var/tmp/arx-b49.img
  mkfs.ext4 -q -F /var/tmp/arx-b49.img && mkdir -p /mnt/arx-b49 && mount -o loop /var/tmp/arx-b49.img /mnt/arx-b49
  install -m 4755 /usr/bin/id /mnt/arx-b49/preexisting-id'
v systemctl restart arx  # el primer barrido tras arrancar incluye el recorrido SUID
check "lo que ya estaba en un sistema de ficheros recién vigilado se adopta y se dice (no crítico)" \
  wait_for 90 incident "watches SUID binaries on /mnt/arx-b49; 1 already there were taken as known"
check "no se acusa como nuevo" no_incident "new SUID binary: /mnt/arx-b49/preexisting-id"
v install -m 4755 /usr/bin/id /mnt/arx-b49/planted-id
v systemctl restart arx
check "un SUID plantado después en ese sistema de ficheros: alerta crítica" \
  wait_for 90 incident "new SUID binary: /mnt/arx-b49/planted-id"
v bash -c 'umount /mnt/arx-b49; rm -rf /mnt/arx-b49 /var/tmp/arx-b49.img'

step "intentos denegados (B50): fanotify no los ve; la regla de auditd sí"
denied_rules() { local out; out=$(v auditctl -l); grep -q "path=/etc/shadow .*key=arx_denied" <<<"$out"; }
check "precondición: las reglas de aperturas fallidas están en auditd" wait_for 30 denied_rules
limactl shell "$VM" cat /etc/shadow >/dev/null 2>&1   # el usuario de la sesión olvidó sudo: denegado, no cuenta
v systemd-run --quiet --wait --uid=nobody --unit=acme-deny sh -c 'cat /etc/shadow >/dev/null 2>&1; true'
check "un servicio como nobody que intenta leer /etc/shadow: se avisa" \
  wait_for 75 incident "nobody tried to open /etc/shadow and the kernel denied it (/usr/bin/cat"
SESSION_USER=$(limactl shell "$VM" id -un | tr -d '[:space:]')
check "el intento desde una sesión de login no cuenta" not_in_incidents "$SESSION_USER tried to open /etc/shadow"
check "una lectura permitida no se cuenta como denegada" not_in_incidents 'root tried to open'

step "auditd: un fichero de identidad y un señuelo llegan por el lector propio del log (B72)"
# `ausearch --checkpoint` no entregaba los eventos nuevos en auditd 4.0: estas dos claves no llegaban nunca.
v bash -c 'rm -rf /srv/arx-canary-lab && mkdir -p /srv/arx-canary-lab'
v arx canaries plant --in /srv/arx-canary-lab >/dev/null 2>&1
CANARY=$(limactl shell "$VM" sudo ls -A /srv/arx-canary-lab | head -1 | tr -d '[:space:]')
canary_rule() { local out; out=$(v auditctl -l); grep -qF -- "-w /srv/arx-canary-lab/$CANARY -p rwa -k arx_canary" <<<"$out"; }
check "precondición: señuelo plantado ($CANARY) y vigilado por auditd" wait_for 30 canary_rule
v touch /etc/passwd
v cat "/srv/arx-canary-lab/$CANARY" >/dev/null
check "escribir en /etc/passwd llega como «auditd · identity», con el programa" \
  wait_for 75 incident "auditd · identity: .*/etc/passwd using /usr/bin/touch"
check "abrir el señuelo llega como «canary accessed», con el programa" \
  wait_for 75 incident "canary accessed · .*$CANARY using /usr/bin/cat"

v bash -c 'systemctl disable --now acme-lib acme-read >/dev/null 2>&1; rm -rf /dev/shm/evil.so /tmp/acme-lib-flag /tmp/acme-read-flag /srv/arx-canary-lab'
echo
[ "$FAILED" = 0 ] && echo "══ LAB DE LIBRERÍAS Y FICHEROS COMPLETO ══" || echo "══ LAB DE LIBRERÍAS Y FICHEROS CON FALLOS (ver [FAIL]) ══"
exit "$FAILED"
