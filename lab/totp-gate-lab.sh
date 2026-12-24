#!/usr/bin/env bash
# Lab de los secretos TOTP solo del gate (0.1.2, revisión de L3), en UNA VM Lima con bpf-lsm (por defecto cobr-d13,
# Debian 13), con el paquete de este árbol:
#   1. servidor con su superadmin y la autoprotección puesta (antes de instalar el servicio: así no se reinicia el gate);
#   2. el gate escribe /var/lib/arx/gate-totp.json (0600) y el guardián quita los secretos de /etc/arx/secrets.json;
#   3. root no puede abrir el fichero del gate (el núcleo lo niega) y eso es un aviso crítico; `arx protect` lo dice;
#   4. el código de la cuenta sigue valiendo (lo comprueba el gate);
#   5. un subadmin nuevo: su secreto pasa por secrets.json, el gate lo toma, sale de secrets.json y su código vale.
# Con ARX_LAB_RESTART=1, además, `systemctl restart arx-gate` y el código sigue valiendo (lo lee de su fichero). Va
# aparte porque, con la autoprotección puesta, reiniciar el gate de release/0.1.2 podía colgar la VM (lo arregla la pista
# gatefix).
#   bash lab/totp-gate-lab.sh           (ARX_LAB_VM=otra para usar otra VM; ARX_LAB_KEEP=1 para dejarla encendida)
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-cobr-d13}
ACCT=labadmin
KEY="una clave larga del laboratorio"
SUB=lab-ops
SUBKEY="una clave larga del subadmin del laboratorio"
PASS=0; FAIL=0
W=$(mktemp -d)
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
on() { limactl shell "$VM" sudo env ARX_LANG=en bash -c "$1"; }
# testigo: cat lo intentó y el núcleo contestó que no (EPERM o EACCES), no que el fichero no esté
denied_read() { on "cat '$1' 2>&1 >/dev/null | grep -qE 'Operation not permitted|Permission denied'"; }
# un código NUEVO de una cuenta, con su secreto tomado como lo haría la persona: el fichero de alta de `arx setup` o el
# que el lab guardó al dar de alta al subadmin (secrets.json ya no lo tiene en cuanto el gate lo toma)
fresh() {
    local who=$1 w
    # al final de una ventana, la siguiente: el código se calcula en la VM un poco después y caería en otra ventana que la
    # apuntada (la próxima orden reusaría ese código: «already used»; invitación vacía en el lab del 15-dic)
    if [ $(( $(date +%s) % 30 )) -ge 26 ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); fi
    w=$(( $(date +%s) / 30 ))
    if [ "$w" = "$(cat "$W/win-$who" 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
    echo "$w" > "$W/win-$who"
    on "python3 -c \"import base64,time,hmac,hashlib,struct,os,re
s=''
if os.path.exists('/root/lab-totp-$who'): s=open('/root/lab-totp-$who').read().strip()
if not s: s=re.search('secret=([A-Z2-7]+)', open('/etc/arx/enroll-$who.txt').read()).group(1)
h=hmac.new(base64.b32decode(s),struct.pack('>Q',int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15
print(str((struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%10**6).zfill(6))\""
}
acct() { local c; c=$(fresh "$ACCT"); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_LANG=en ARX_ACCOUNT="$ACCT" arx "$@" 2>&1; }
disk_has() { on "python3 -c \"import json,sys; d=json.load(open('/etc/arx/secrets.json')).get('accounts_totp') or {}; sys.exit(0 if '$1' in d else 1)\""; }
disk_gone() { ! disk_has "$1"; }
# verificación de c0dbcc0: «config set lang» fallaba («unknown key lang») y el grep casaba con el error. Una orden que
# de verdad pide clave y código y dice si se hizo: abrir la ventana («Open for») y cerrarla en seguida
code_ok() {
  local R; R=$(acct protect unlock); on "arx protect lock >/dev/null 2>&1"
  grep -q 'Open for' <<<"$R" && return 0
  sed 's/^/    · /' <<<"$R" | tail -6 >&2; return 1
}

wipe() {
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && test -s /etc/arx/enroll-$ACCT.txt" >/dev/null 2>&1 \
        && acct authorize-upgrade --remove >/dev/null 2>&1
    on "arx service uninstall >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq arx >/dev/null 2>&1; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ el paquete no se quitó con su permiso (se fuerza)'"
    on "systemctl disable --now arx arx-gate arx-firewall arx-revive.timer >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive dpkg -P --force-all arx >/dev/null 2>&1
        rm -f /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer /etc/systemd/system/arx-maintenance.slice
        rm -rf /etc/systemd/system/arx.service.d; systemctl daemon-reload; systemctl reset-failed
        rm -rf /etc/arx /var/lib/arx /usr/lib/arx /run/arx /tmp/arxsrc /root/answers.json /root/lab-totp-*
        nft delete table inet arx 2>/dev/null; rm -f /etc/audit/rules.d/50-arx.rules; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ arx sigue instalado' || echo '  la VM queda sin Arx'"
}
cleanup() {
    step "limpieza"
    wipe
    rm -rf "$W"
    if [ "${ARX_LAB_KEEP:-0}" != 1 ]; then limactl stop "$VM" >/dev/null 2>&1 && echo "  $VM parada"; fi
}
trap cleanup EXIT

step "1. el paquete de este árbol en $VM, el superadmin y la autoprotección"
limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1
check "bpf-lsm en el núcleo (sin él, el fichero lo lee root: lo dice arx protect)" on "grep -qw bpf /sys/kernel/security/lsm"
if on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]'" >/dev/null 2>&1; then echo "  restos de una pasada anterior: se limpian"; wipe; fi
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --exclude __pycache__ -cf - src packaging \
    | limactl shell "$VM" sudo bash -c 'rm -rf /tmp/arxsrc && mkdir -p /tmp/arxsrc && tar xf - -C /tmp/arxsrc 2>/dev/null'
check "paquete construido e instalado" on "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq ./dist/arx_all.deb >/dev/null 2>&1 && \
    dpkg -l arx | grep -q '^ii'"
on "umask 077; cat > /root/answers.json" <<JSON
{"lang": "en", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high",
 "ip_response": "block"}
JSON
on "arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json"
check "el secreto del superadmin, en secrets.json mientras no hay gate" disk_has "$ACCT"
on "arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1; arx protect on >/dev/null 2>&1
    arx service install >/dev/null 2>&1"
check "el guardián y el gate en marcha" waitfor 30 on "systemctl is-active -q arx && systemctl is-active -q arx-gate"

step "2. el gate se queda con los secretos y salen de secrets.json"
check "el gate escribe su fichero (0600)" waitfor 30 on "test \"\$(stat -c %a /var/lib/arx/gate-totp.json)\" = 600"
check "y el guardián los quita de secrets.json" waitfor 90 disk_gone "$ACCT"

step "3. nadie más puede leerlo"
check "root no puede abrirlo (el núcleo lo niega)" denied_read /var/lib/arx/gate-totp.json
check "arx protect lo dice (fijado en bpffs)" on "arx protect | grep -q 'also with the gate stopped (pinned in bpffs)'"
check "el intento es un aviso crítico" waitfor 60 on "grep -q \"read the secrets of the Arx accounts' codes\" /var/lib/arx/incidents.jsonl"

check "el gate no lanza ningún proceso (10 s mirando su cgroup)" on "g=\$(systemctl show -p MainPID --value arx-gate); \
    for i in \$(seq 50); do for p in \$(cat /sys/fs/cgroup/system.slice/arx-gate.service/cgroup.procs); do \
      [ \"\$p\" = \"\$g\" ] || { echo \"  hijo: \$p \$(cat /proc/\$p/comm)\"; exit 1; }; done; sleep 0.2; done"

step "4. el código del superadmin sigue valiendo (lo comprueba el gate)"
check "una orden con su clave y su código (protect unlock: «Open for»)" code_ok

step "5. un subadmin nuevo: su secreto pasa por secrets.json y se queda en el gate"
INV=$(acct account invite "$SUB" --role subadmin --perms read,operate)
ENR=$(sed -nE 's/.*\(valid 48 h, once\): ([A-Z0-9-]+).*/\1/p' <<<"$INV")
check "invitación" test -n "$ENR"
[ -n "$ENR" ] || sed 's/^/    · /' <<<"$INV" | tail -4
on "python3 - <<'PY'
import base64, os, sys, time
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import accounts, totp
ok, why, secret, seed = accounts.enroll('$SUB', '$ENR', '$SUBKEY')
assert ok, why
fd = os.open('/root/lab-totp-$SUB', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, secret.encode()); os.close(fd)
print(accounts.check_code('$SUB', totp._code(base64.b32decode(secret), int(time.time() // 30)), perm='activate'))
PY" >/dev/null
date +%s | awk '{print int($1/30)}' > "$W/win-$SUB"
check "su secreto sale de secrets.json cuando el gate lo tiene" waitfor 90 disk_gone "$SUB"
C=$(fresh "$SUB")
check "y su código vale (su clave y su código, comprobados por el gate)" on "python3 -c \"import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import accounts
c = accounts.authorize_creds('operate', 'lab check', ask=lambda p: '$SUB' if 'ccount' in p else '$C', ask_secret=lambda p: '$SUBKEY')
sys.exit(0 if c is not None else 1)\""

step "6. verificación de 0c8abc4 (punto 2): el conjunto fijado sobrevive al gate"
gate_secrets() { on "python3 -c \"import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect as s; print((s.ask_gate({'op': 'status'}) or {}).get('secrets'))\""; }
if on "ls -d /sys/fs/bpf/arx-sec-* >/dev/null 2>&1"; then
    pass "el conjunto está fijado en bpffs"
    # lo destructivo, solo con el conjunto fijado (si no, un umount que pasa deja la VM sin bpffs hasta reiniciar)
    # testigo: después del intento, el fichero fijado sigue ahí (ls lo ve)
    check "root no quita lo fijado" on "! rm -f /sys/fs/bpf/arx-sec-*/who 2>/dev/null && ls /sys/fs/bpf/arx-sec-*/who >/dev/null"
    # testigo: después del intento, /sys/fs/bpf sigue montado
    check "ni desmonta /sys/fs/bpf" on "umount /sys/fs/bpf 2>/dev/null; mountpoint -q /sys/fs/bpf"
else
    fail "el conjunto está fijado en bpffs (el gate dice: $(gate_secrets))"
fi
on "systemctl stop arx-gate"
check "con el gate PARADO, root sigue sin poder abrirlo" denied_read /var/lib/arx/gate-totp.json
# verificación de c0dbcc0 (alta): un programa BPF escribía en un mapa por un descriptor de SOLO LECTURA
on "cat > /root/rofd.py" <<'PY'
import ctypes, glob, struct, sys
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b
fd = b.obj_get(glob.glob("/sys/fs/bpf/arx-sec-*/who")[0], b.BPF_F_RDONLY)
code = b.assemble([b.st_dw(10, -16, 1), b.st_dw(10, -8, 0), b.st_w(10, -20, 2), b.ld_map_fd(1, fd),
                   b.mov_reg(2, 10), b.add_imm(2, -16), b.mov_reg(3, 10), b.add_imm(3, -20), b.mov_imm(4, 0),
                   b.call(b.HELPER_MAP_UPDATE), b.mov_imm(0, 0), b.exit_()])
ibuf = ctypes.create_string_buffer(code, len(code))
lic = ctypes.create_string_buffer(b"GPL")
attr = b._attr([(0, "I", 1), (4, "I", len(code) // 8), (8, "Q", ctypes.addressof(ibuf)), (16, "Q", ctypes.addressof(lic))])
try:
    b._sys(b.BPF_PROG_LOAD, attr)
    print("CARGÓ: un programa puede escribir en who")
    sys.exit(1)
except OSError as e:
    print("negado:", e)
PY
check "ni un programa BPF escribe en sus mapas con un descriptor de solo lectura (BPF_F_RDONLY_PROG)" on "python3 /root/rofd.py"
on "systemctl start arx-gate"
check "el gate vuelve" waitfor 60 on "systemctl is-active -q arx-gate"
check "el guardián le pasa los secretos (relevo, en segundos)" waitfor 20 on "arx protect | grep -q 'pinned in bpffs'"
check "el código del superadmin sigue valiendo tras el relevo (protect unlock: «Open for»)" code_ok
check "y root sigue sin poder abrirlo" denied_read /var/lib/arx/gate-totp.json
check "la memoria del gate, fuera del swap" on "arx protect | grep -q 'locked (never written to swap)'"

step "6b. código ajeno en el gate (verificación de c0dbcc0): sin relevo"
on "systemctl set-environment LD_PRELOAD=/nonexistent-arx-lab.so"
on "systemctl restart arx-gate"
# testigo: el gate tiene proceso y su entorno se leyó (no vacío)
check "con LD_PRELOAD en el entorno de systemd, el gate no lo recibe (UnsetEnvironment)" waitfor 30 on \
    "G=\$(systemctl show -p MainPID --value arx-gate) && [ \"\$G\" != 0 ] && e=\$(tr '\\0' '\\n' < /proc/\$G/environ) && [ -n \"\$e\" ] && ! grep -q '^LD_PRELOAD=' <<<\"\$e\""
check "y el relevo se hace" waitfor 20 on "arx protect | grep -q 'pinned in bpffs'"
on "systemctl unset-environment LD_PRELOAD"
on "ls /lib/*-linux-gnu/libdl.so.2 | head -1 > /etc/ld.so.preload; systemctl restart arx-gate"
sleep 15
check "con /etc/ld.so.preload, el guardián no le pasa los secretos" on "arx protect | grep -q 'waits for the guardian'"
on "rm -f /etc/ld.so.preload; systemctl restart arx-gate"
check "sin él, el relevo se hace" waitfor 30 on "arx protect | grep -q 'pinned in bpffs'"

step "7. una actualización del paquete: el gate y el guardián se van por una salida aceptada (vacante)"
OLDSET=$(on "ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null | head -1")
check "reinstalar el paquete (preinst para los dos; postinst los arranca)" on "cd /tmp/arxsrc && \
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq --reinstall ./dist/arx_all.deb >/dev/null 2>&1"
check "el guardián y el gate vuelven" waitfor 60 on "systemctl is-active -q arx && systemctl is-active -q arx-gate"
# testigo: había un conjunto antes (OLDSET) y ahora hay uno
check "el gate nuevo fija un conjunto nuevo y el vacante se va" waitfor 60 on \
    "[ -n '$OLDSET' ] && test \"\$(ls -d /sys/fs/bpf/arx-sec-* 2>/dev/null)\" != '' && ! test -e '$OLDSET'"
check "y lee los secretos sin esperar a nadie" waitfor 60 on "arx protect | grep -q 'pinned in bpffs'"
check "el código del superadmin vale tras la actualización (protect unlock: «Open for»)" code_ok
check "root sigue sin poder abrirlo" denied_read /var/lib/arx/gate-totp.json

step "8. mantenimiento normal (ventana, parar el guardián, reiniciar el gate): la salida sin reiniciar"
R=$(acct protect unlock)
check "ventana abierta con la cuenta" bash -c "grep -q 'Open for' <<<\"$R\""
on "systemctl stop arx"
on "arx protect lock >/dev/null 2>&1"
on "systemctl restart arx-gate"
check "el gate vuelve" waitfor 60 on "systemctl is-active -q arx-gate"
check "y espera: nadie puede pasarle los secretos (el guardián está parado)" waitfor 30 on \
    "arx protect | grep -q 'waits for the guardian'"
NEWKEY="otra clave larga del laboratorio para recuperar"
check "rehacer el código con las 12 palabras y una clave nueva (comprobadas por el gate)" on "python3 -c \"import base64, re, sys, time
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import accounts, totp
words = re.search(r'Recovery words: (.+)', open('/etc/arx/enroll-$ACCT.txt').read()).group(1).strip()
ok, why, secret, seed = accounts.recover('$ACCT', words, '$NEWKEY')
assert ok, why
open('/root/lab-totp-$ACCT', 'w').write(secret)
assert accounts.check_code('$ACCT', totp._code(base64.b32decode(secret), int(time.time() // 30)), perm='activate') is None
\""
KEY=$NEWKEY
check "el gate empieza de nuevo con lo que tiene, sin esperar" waitfor 30 on "arx protect | grep -q 'pinned in bpffs'"
check "el código nuevo vale (protect unlock: «Open for»)" code_ok
check "y root no abre el fichero nuevo" denied_read /var/lib/arx/gate-totp.json
# verificación de e8f946b: el conjunto viejo lista el inodo del fichero de antes hasta reiniciar; si se liberara, ext4 lo
# daría a otro fichero y nadie podría abrirlo
check "el fichero de antes, aparte (su inodo sigue ocupado)" on "ls /var/lib/arx/gate-totp.json.locked-arx-sec-* >/dev/null 2>&1"
check "ningún fichero nuevo del mismo sistema de ficheros da EPERM (400)" on "python3 -c \"import os
d = '/var/lib/arx/lab-ino'; os.makedirs(d, exist_ok=True); bad = []
for i in range(400):
    q = os.path.join(d, str(i))
    try:
        open(q, 'w').write('x'); open(q).read()
    except PermissionError:
        bad.append(q)
for i in range(400):
    os.unlink(os.path.join(d, str(i)))
os.rmdir(d)
print('EPERM:', bad[:3]); raise SystemExit(1 if bad else 0)\""
on "systemctl start arx"
check "el guardián vuelve" waitfor 60 on "systemctl is-active -q arx"

step "9. matar a los dos a la fuerza: nadie lee los secretos hasta reiniciar (falla cerrado)"
# el guardián solo se deja matar cuando el gate de antes ha terminado de salir (sus enlaces del núcleo se sueltan al
# cerrarse) y antes de que systemd lo rearranque (RestartSec=2): se intenta cada 50 ms en esa ventana
check "matar al gate y, en cuanto se puede, al guardián" on "G=\$(systemctl show -p MainPID --value arx); \
    systemctl kill -s KILL arx-gate; for i in \$(seq 200); do kill -KILL \$G 2>/dev/null && exit 0; sleep 0.05; done; exit 1"
check "vuelven los dos (systemd)" waitfor 90 on "systemctl is-active -q arx && systemctl is-active -q arx-gate"
check "el gate nuevo espera: el núcleo guarda los secretos para el que murió" waitfor 60 on \
    "arx protect | grep -q 'waits for the guardian'"
check "root sigue sin poder abrirlo" denied_read /var/lib/arx/gate-totp.json
# el guardián lo mira en cada barrido (cada 30 s) y avisa pasado un minuto desde que vio esperar al gate
if waitfor 240 on "grep -q \"the guardian could not hand them over\" /var/lib/arx/incidents.jsonl"; then
    pass "y al minuto, un aviso crítico que dice que reiniciar lo libera"
else
    fail "y al minuto, un aviso crítico que dice que reiniciar lo libera"
    on "journalctl -u arx --since '-6min' --no-pager | tail -25; arx protect 2>&1 | tail -6"
fi

echo
echo "totp-gate-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
