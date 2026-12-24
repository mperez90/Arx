#!/usr/bin/env bash
# 0.1.2 (dnstemprano): el vigía del DNS desde el arranque (arx-dnsearly.service), con reinicios REALES del host.
#   bash lab/dnsearly-lab.sh                      # VM de Lima dnse-d13 (Debian 13); la crea si no existe
#   ARX_LAB_VM=otra ARX_LAB_REV=<commit> bash lab/dnsearly-lab.sh
# Lo que mide, en un núcleo y un systemd de verdad:
#   · un servicio de arranque abre una conexión a una IP global SIN DNS antes de que arranque el guardián y recibe
#     órdenes: con el vigía, c2_command alto («una dirección que nadie resolvió»); sin él, Arx no lo afirma;
#   · otro servicio de arranque resuelve su destino por DNS antes del guardián: no sale como «sin DNS»;
#   · el vigía escucha desde antes de la red (Before=network-pre.target), sin procesos, endurecido;
#   · no se para sin cuenta (systemctl stop/kill, kill de root) y se va limpio en un apagado;
#   · con código nuevo instalado se reinicia él solo sin dejar un tramo sin vigilar; doctor; desinstalar lo quita.
# La «Internet» del lab es un espacio de red propio en la VM (45.9.148.0/24 hacia un veth): nada sale de la VM.
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-dnse-d13}
REV=${ARX_LAB_REV:-HEAD}
# la consola de la VM de cada apagado (lo que el diario no llega a guardar si el apagado se alarga), aquí
SERIAL_DIR=${ARX_LAB_SERIAL_DIR:-$(mktemp -d)}
ACCT=labadmin
KEY="una clave larga del laboratorio"
# cada fase con sus destinos (lo ya visto por Arx en una fase no se repite en la siguiente)
C2A=45.9.148.97     # fase A: el destino sin DNS
OKA=45.9.148.98     # fase A: el que se resuelve
C2=45.9.148.99      # fase B: el destino sin DNS
OK=45.9.148.96      # fase B: el que se resuelve
NS=45.9.148.53      # su servidor DNS
FAILED=0
LASTWIN=$(mktemp)
trap 'rm -f "$LASTWIN"' EXIT

step() { echo; echo "══ $1 ══"; }
pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAILED=1; }
check() { local d="$1"; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
v() { limactl shell "$VM" sudo "$@"; }
vsh() { limactl shell "$VM" sudo sh -c "$1"; }
# testigo: systemd de la VM contesta el estado (inactive o failed); no basta con que limactl o systemctl fallen
unit_stopped() { local s; s=$(v systemctl show -p ActiveState --value "$1") || return 1; s=${s%$'\r'}
  [ "$s" = inactive ] || [ "$s" = failed ]; }
# testigo: la VM contesta antes de que cuente que algo no está
vm_absent() { v true || return 1; ! v test -e "$1"; }
# testigo: tras el intento, systemd dice que la unidad sigue activa (no basta con que limactl falle)
stop_refused() { v true || return 1; ! v systemctl stop "$1" 2>/dev/null && v systemctl is-active -q "$1"; }
vpy() { limactl shell "$VM" sudo python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); $1"; }
# con plazo de reloj (si el Mac se duerme, no un bucle sin fin)
within() { local end=$((SECONDS + $1)); shift; while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 3; done; return 1; }
acode() {
  local w last; w=$(( $(date +%s) / 30 )); last=$(cat "$LASTWIN" 2>/dev/null); last=${last:-0}
  if [ "$w" -le "$last" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
  echo "$w" > "$LASTWIN"
  # el secreto, como en lab/systemd/lib.sh: con release ya no está en secrets.json en cuanto lo tiene el gate; el lab lo
  # toma del fichero de alta que deja `arx setup`
  vpy "import base64, pathlib, re
from arx import config, totp
s = (config.load_secrets().get('accounts_totp') or {}).get('$ACCT') or ''
e = config.config_dir() / 'enroll-$ACCT.txt'
if not s and e.exists():
    m = re.search(r'secret=([A-Z2-7]+)', e.read_text())
    s = m.group(1) if m else ''
print(totp._code(base64.b32decode(s), $w))"
}
acct() { local c; c=$(acode); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_ACCOUNT="$ACCT" arx "$@"; }
boot_id() { v cat /proc/sys/kernel/random/boot_id; }
wpid() { v systemctl show -p MainPID --value arx-dnsearly; }
reboot_vm() {
  local t0=$SECONDS
  limactl stop "$VM" >/dev/null 2>&1
  STOP_S=$((SECONDS - t0))
  cp "$HOME/.lima/$VM/serialv.log" "$SERIAL_DIR/apagado-$(date +%H%M%S).log" 2>/dev/null
  limactl start "$VM" >/dev/null 2>&1 || { echo "la VM no volvió a arrancar"; exit 2; }
  within 180 vsh "systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'" || true
}
# lo que Arx guardó de c2_command hacia una IP: «sev literal» por línea
c2_seen() {
  vpy "import json
for line in open('/var/lib/arx/incidents.jsonl', errors='replace'):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    t = e.get('target') if isinstance(e.get('target'), dict) else {}
    if 'c2_command' in (e.get('kind'), e.get('finding_kind')) and t.get('ip') == '$1':
        print(e.get('sev'), t.get('literal'))" 2>/dev/null
}
has_high_literal() { c2_seen "$1" | grep -q '^high True$'; }
no_literal() { ! c2_seen "$1" | grep -q ' True$'; }
has_any() { [ -n "$(c2_seen "$1")" ]; }

step "VM $VM"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  limactl create --name "$VM" --tty=false --cpus 2 --memory 2 --disk 12 template://debian-13 >/dev/null 2>&1 \
    || { echo "no se pudo crear la VM"; exit 2; }
fi
limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1
within 180 vsh "systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'" || true
echo "lsm: $(v cat /sys/kernel/security/lsm) · núcleo $(v uname -r) · systemd $(v systemctl --version | head -1)"
echo "consola de los apagados: $SERIAL_DIR"
vsh "mkdir -p /etc/systemd/journald.conf.d; printf '[Journal]\nForwardToConsole=yes\nTTYPath=/dev/hvc0\nMaxLevelConsole=info\n' \
  > /etc/systemd/journald.conf.d/50-lab-console.conf; systemctl restart systemd-journald"

step "instalación: el .deb de esta rama, setup, base y servicio"
vsh "rm -rf /build && mkdir -p /build"
git archive "$REV" src packaging | limactl shell "$VM" sudo tar -x -C /build
vsh "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -qq update >/dev/null 2>&1; \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nftables iproute2 python3 >/dev/null 2>&1; \
     cd /build && packaging/build-deb.sh 2>&1 | tail -1 && \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y ./dist/arx_all.deb >/dev/null 2>&1"
check "el paquete instala arx (configurado)" vsh "arx --version && dpkg-query -W -f='\${Status}' arx | grep -q 'install ok installed'"
printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high"}\n' \
  "$ACCT" "$KEY" | limactl shell "$VM" sudo sh -c 'umask 077; cat > /root/answers.json'
v arx setup --answers /root/answers.json >/dev/null 2>&1
v rm -f /root/answers.json
v arx recon >/dev/null 2>&1; v arx learn >/dev/null 2>&1; v arx learn >/dev/null 2>&1
v arx learn --seal 2>&1 | tail -1
v arx service install 2>&1 | tail -1
check "arx.service activo" within 60 v systemctl is-active -q arx
check "arx-dnsearly.service activo" within 30 v systemctl is-active -q arx-dnsearly
check "habilitado al arranque (sysinit.target)" v test -L /etc/systemd/system/sysinit.target.wants/arx-dnsearly.service
check "su regla está en la tabla de Arx" vsh "nft list chain inet arx input | grep -q 'arxdnse:'"
check "su unidad, sellada" vsh "grep -q arx-dnsearly.service /var/lib/arx/self.json"

step "los servicios de arranque del lab (red propia, servidor de órdenes, dos clientes)"
vsh 'mkdir -p /opt/arxlab'
limactl shell "$VM" sudo tee /opt/arxlab/net.sh >/dev/null <<EOF
#!/bin/sh
ip netns add labc2 2>/dev/null
ip link add vc2h type veth peer name vc2n
ip link set vc2n netns labc2
ip addr add 10.99.0.1/30 dev vc2h && ip link set vc2h up
ip netns exec labc2 sh -c 'ip addr add 10.99.0.2/30 dev vc2n; for a in $C2A $OKA $C2 $OK $NS; do ip addr add \$a/32 dev vc2n; done
  ip link set vc2n up; ip link set lo up; ip route add default via 10.99.0.1'
for a in $C2A $OKA $C2 $OK $NS; do ip route add \$a/32 via 10.99.0.2; done
EOF
limactl shell "$VM" sudo tee /opt/arxlab/c2srv.py >/dev/null <<'EOF'
import socket, struct, threading, time
def orders(c):
    try:
        for _ in range(120):
            time.sleep(10)
            c.sendall(b"run\n")
    except OSError:
        pass
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 4444)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=orders, args=(c,), daemon=True).start()
def dns():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("45.9.148.53", 53))
    while True:
        q, peer = u.recvfrom(512)
        qid, end = q[:2], 12
        while q[end]:
            end += 1 + q[end]
        question = q[12:end + 5]
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(open("/opt/arxlab/answer").read().strip())
        u.sendto(qid + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0) + question + ans, peer)
threading.Thread(target=dns, daemon=True).start()
tcp()
EOF
limactl shell "$VM" sudo tee /opt/arxlab/client.py >/dev/null <<'EOF'
import os, socket, struct, subprocess, sys, time
dst = sys.argv[1]
if dst == "resolve":   # pregunta por DNS (UDP/53) y se conecta a lo que le contestan
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5); u.connect(("45.9.148.53", 53))
    u.send(struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x02ok\x05c2lab\x04test\x00" + struct.pack("!HH", 1, 1))
    r = u.recv(512)
    dst = socket.inet_ntoa(r[-4:])
s = socket.create_connection((dst, 4444), timeout=20)
s.settimeout(None)
addr = os.environ.get("NOTIFY_SOCKET")
if addr:
    n = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    n.connect("\0" + addr[1:] if addr.startswith("@") else addr)
    n.sendall(b"READY=1")
while True:
    if not s.recv(64):
        time.sleep(86400)
    subprocess.Popen(["/bin/sh", "-c", "sleep 3; true"])   # una shell que sigue siendo shell unos segundos
EOF
vsh 'chmod 0755 /opt/arxlab/net.sh
printf "[Unit]\nAfter=network-pre.target\nBefore=network.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/opt/arxlab/net.sh\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/lab-c2net.service
printf "[Unit]\nAfter=lab-c2net.service\nRequires=lab-c2net.service\n[Service]\nExecStart=/usr/sbin/ip netns exec labc2 /usr/bin/python3 /opt/arxlab/c2srv.py\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/lab-c2srv.service'
echo "$OKA" | limactl shell "$VM" sudo tee /opt/arxlab/answer >/dev/null
for x in "direct $C2A" "resolved resolve"; do set -- $x
  printf '[Unit]\nAfter=lab-c2srv.service\nBefore=arx.service\n[Service]\nType=notify\nNotifyAccess=main\nExecStartPre=/bin/sleep 1\nExecStart=/usr/bin/python3 /opt/arxlab/client.py %s\nTimeoutStartSec=30\n[Install]\nWantedBy=multi-user.target\n' "$2" \
    | limactl shell "$VM" sudo tee "/etc/systemd/system/lab-$1.service" >/dev/null
done
vsh 'systemctl daemon-reload && systemctl enable lab-c2net lab-c2srv lab-direct lab-resolved >/dev/null 2>&1'
check "los servicios del lab, habilitados" v systemctl is-enabled -q lab-direct

step "A · sin el vigía: Arx no afirma «sin DNS» de lo que se abrió antes de que él mirara"
v systemctl disable arx-dnsearly >/dev/null 2>&1
v systemctl mask arx-dnsearly >/dev/null 2>&1
B0=$(boot_id); reboot_vm; B1=$(boot_id)
check "reinicio real (otro boot_id)" test "$B0" != "$B1"
clients_first() {
  vsh "g=\$(systemctl show -p ActiveEnterTimestampMonotonic --value arx); for u in lab-direct lab-resolved; do \
       t=\$(systemctl show -p ActiveEnterTimestampMonotonic --value \$u); [ \$t -gt 0 ] && [ \$t -lt \$g ] || exit 1; done"
}
check "los dos clientes del lab conectaron antes que el guardián" clients_first
check "el vigía no corre (enmascarado)" unit_stopped arx-dnsearly
check "c2_command hacia $C2A visto" within 240 has_any "$C2A"
echo "  c2_command hacia $C2A: $(c2_seen "$C2A" | tr '\n' ' ') · hacia $OKA: $(c2_seen "$OKA" | tr '\n' ' ')"
check "sin el vigía, Arx no afirma «nadie la resolvió» hacia $C2A" no_literal "$C2A"
# la fase B, con otros destinos: el cliente sin DNS va a $C2 y el DNS contesta $OK
echo "$OK" | limactl shell "$VM" sudo tee /opt/arxlab/answer >/dev/null
vsh "sed -i 's|client.py $C2A|client.py $C2|' /etc/systemd/system/lab-direct.service && systemctl daemon-reload"
v systemctl unmask arx-dnsearly >/dev/null 2>&1
v systemctl enable arx-dnsearly >/dev/null 2>&1

step "B · con el vigía: la conexión del arranque, sin DNS, es alta"
B0=$(boot_id); reboot_vm; B1=$(boot_id)
check "reinicio real (otro boot_id)" test "$B0" != "$B1"
# testigo: el reinicio fue de verdad (otro boot_id: la comprobación de arriba), así que STOP_S midió un apagado
check "apagado en $STOP_S s (el vigía se va en un apagado sin esperar a nadie)" test "$STOP_S" -lt 60
vsh "journalctl -b 0 -o short-monotonic --no-pager -u arx-dnsearly -u network-pre.target -u lab-direct -u arx \
     | grep -E 'Started|Reached|listening' | head -8 | sed 's/^/  /'"
order_ok() {
  vsh "w=\$(systemctl show -p ActiveEnterTimestampMonotonic --value arx-dnsearly); \
       n=\$(systemctl show -p ActiveEnterTimestampMonotonic --value systemd-networkd networking 2>/dev/null | sort -n | tail -1); \
       i=\$(systemctl show -p ActiveEnterTimestampMonotonic --value lab-direct); \
       g=\$(systemctl show -p ActiveEnterTimestampMonotonic --value arx); echo \"  vigía \$w · red \$n · cliente \$i · guardián \$g\"; \
       [ \$w -gt 0 ] && [ \$i -gt 0 ] && [ \$w -lt \$i ] && [ \$i -lt \$g ]"
}
check "el vigía escucha antes que el cliente, y el cliente conecta antes que el guardián" order_ok
check "lo que guardó: este arranque, escuchando desde antes de la red, con las conexiones de entonces" vpy "
from arx.modules import dnsearly
d = dnsearly.store(force=True)
print('  ', {k: d[k] for k in ('listening', 'bound', 'rule', 'net_up', 'before_at', 'answers')}, len(d['before']), 'conexiones de antes')
assert d['same_boot'] and d['listening'] and d['net_up'] is False and d['before_at'] is not None"
check "c2_command ALTO hacia $C2 («una dirección que nadie resolvió»), con la conexión abierta antes que el guardián" \
  within 300 has_high_literal "$C2"
echo "  c2_command hacia $C2: $(c2_seen "$C2" | tr '\n' ' ') · hacia $OK: $(c2_seen "$OK" | tr '\n' ' ')"
check "c2_command hacia $OK visto" within 120 has_any "$OK"
check "lo que se resolvió por DNS antes del guardián no sale como «sin DNS»" no_literal "$OK"
check "y el guardián sabe que $OK salió de una respuesta DNS (la vio el vigía)" vpy "
from arx.modules import dnsearly
assert dnsearly.resolved_at('$OK') is not None"
# una respuesta DNS que nadie de este host pidió (origen 53, hacia un puerto UDP abierto) no se adopta: ni el vigía ni
# el guardián la toman como «resuelto»
vsh "timeout 12 python3 -c \"import socket; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('0.0.0.0', 9999)); u.settimeout(10); u.recvfrom(2048)\" >/dev/null 2>&1 &"
sleep 1
limactl shell "$VM" sudo ip netns exec labc2 python3 -c "
import socket, struct
name = b''.join(bytes([len(x)]) + x for x in b'wordpress.org'.split(b'.')) + b'\0'
msg = struct.pack('!HHHHHH', 0x1234, 0x8180, 1, 1, 0, 0) + name + struct.pack('!HH', 1, 1)
msg += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4) + socket.inet_aton('45.9.148.77')
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.99.0.2', 53)); s.sendto(msg, ('10.99.0.1', 9999))"
sleep 12   # lo del guardián se guarda cada 10 s
check "una respuesta forjada desde la red no es «resuelto» (ni para el vigía ni para el guardián)" vpy "
import json
e = json.load(open('/var/lib/arx/dns_early.json')).get('resolved') or {}
g = json.load(open('/var/lib/arx/dns_seen.json')).get('resolved') or {}
print('   vigía:', e.get('45.9.148.77'), '· guardián:', g.get('45.9.148.77'))
assert '45.9.148.77' not in e and '45.9.148.77' not in g"
check "doctor: dns_boot ✓" vsh "arx doctor --json | python3 -c 'import json,sys; c={x[\"id\"]: x for x in json.load(sys.stdin)[\"checks\"]}[\"dns_boot\"]; print(\"  \", c[\"status\"], c[\"detail\"]); sys.exit(c[\"status\"] != \"ok\")'"
check "endurecido: sin procesos (seccomp), sin volcados, solo CAP_NET_ADMIN" vsh "p=\$(systemctl show -p MainPID --value arx-dnsearly); \
  grep -q '^Seccomp:[[:space:]]*2' /proc/\$p/status && grep -q '^NoNewPrivs:[[:space:]]*1' /proc/\$p/status \
  && [ \"\$(grep CapBnd /proc/\$p/status | awk '{print \$2}')\" = 0000000000001000 ]"

step "C · autoprotección: no se para sin una cuenta"
v arx protect on 2>&1 | tail -1
check "el drop-in del vigía está" v test -f /etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf
P=$(wpid)
check "systemctl stop arx-dnsearly: negado" stop_refused arx-dnsearly
v systemctl kill -s TERM arx-dnsearly >/dev/null 2>&1
sleep 3
check "systemctl kill -s TERM: sigue el mismo proceso" test "$(wpid)" = "$P"
v kill -TERM "$P" >/dev/null 2>&1; v kill -KILL "$P" >/dev/null 2>&1
sleep 4
check "kill -TERM/-KILL de root: sigue escuchando (el mismo, o vuelto a arrancar)" within 20 v systemctl is-active -q arx-dnsearly
check "anotado para el guardián (quién intentó pararlo)" vpy "
from arx.modules import dnsearly
d = dnsearly.store(force=True); print('  refused', d['refused']); assert d['refused'] >= 1"
check "y el guardián lo cuenta (self_tamper)" within 90 vsh "grep -q 'DNS watch without an Arx account\|vigía de DNS de Arx sin una cuenta' /var/lib/arx/incidents.jsonl"

step "D · código nuevo: se reinicia solo, sin un tramo sin vigilar"
P=$(wpid)
T0=$(v date +%s.%N)
v touch /usr/lib/arx/arx.pyz
check "otro proceso del vigía en menos de 90 s" within 90 bash -c "[ \"\$(limactl shell $VM sudo systemctl show -p MainPID --value arx-dnsearly)\" != $P ]"
sleep 15
check "entre el vigía y el guardián, el DNS se miró sin pausa durante el relevo" vpy "
import time
from arx import config
from arx.modules import dnsearly, dnstunnel
e = dnsearly.store(force=True)
g = config.read_json(config.state_dir() / 'dns_seen.json', {})
spans = list(e['spans']) + [tuple(x) for x in g.get('coverage') or []]
print('   vigía', [(round(a % 1000, 1), round(b % 1000, 1)) for a, b in e['spans'][-2:]])
assert dnstunnel.covers(spans, $T0 - 5, time.time() - 12)"

step "E · un apagado: se va sin hacer esperar"
reboot_vm   # un arranque con la protección puesta desde el principio
echo "  primer reinicio tras C y D: $STOP_S s"
B0=$(boot_id); reboot_vm
LAST=$(ls -t "$SERIAL_DIR"/apagado-*.log 2>/dev/null | head -1)
# solo awk: con pipefail, «| grep -q» corta la tubería y awk sale con SIGPIPE (141)
shutdown_says() { awk -v s="$1" '/System is powering down/ {on = 1} on && index($0, s) {hit = 1; exit} END {exit !hit}' "$LAST"; }
guard_stopped() { shutdown_says "Stopped arx.service"; }
check "el guardián, parado en el apagado ($STOP_S s)" guard_stopped
if guard_stopped; then   # el vigía se para después del guardián (Before=arx.service)
  check "el vigía se fue por el apagado (consola: $(basename "$LAST"))" shutdown_says "DNS watch: stopping (shutdown)"
  # testigo: la consola vio parar al guardián en el apagado (guard_stopped, la condición de este bloque)
  check "apagado en $STOP_S s con la protección puesta" test "$STOP_S" -lt 60
fi
check "y en este arranque vuelve a escuchar desde antes de la red" within 60 vpy "
from arx.modules import dnsearly
d = dnsearly.store(force=True); assert d['same_boot'] and d['listening'] and d['net_up'] is False"

step "F · desinstalar: no queda nada del vigía"
# como lo haría quien administra con la protección puesta: la ventana de una cuenta y el permiso para quitarlo
v systemctl disable --now lab-direct lab-resolved lab-c2srv lab-c2net >/dev/null 2>&1
gate_answers() { vsh "arx protect 2>/dev/null | grep -q 'nobody outside Arx'"; }
check "el gate contesta (su socket en /run/arx)" within 180 gate_answers
acct protect unlock 2>&1 | tail -1 | sed 's/^/  /'
acct authorize-upgrade --remove 2>&1 | tail -1 | sed 's/^/  /'
v env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq arx 2>&1 | grep -iE "arx:|error" | sed 's/^/  /'
# testigo: dpkg contesta por el paquete y dice que no está (un, pn o rc: quitado), o que no lo conoce
check "el paquete, fuera" bash -c "limactl shell $VM dpkg-query -W -f='\${db:Status-Abbrev}' arx 2>&1 | grep -qE '^(un|pn|rc)|no packages found'"
check "sin la unidad del vigía" vm_absent /etc/systemd/system/arx-dnsearly.service
check "sin su proceso" unit_stopped arx-dnsearly
check "sin su drop-in" vm_absent /etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf

echo
if [ "$FAILED" = 0 ]; then echo "LAB DNSEARLY: OK"; else echo "LAB DNSEARLY: FALLOS"; fi
limactl stop "$VM" >/dev/null 2>&1
exit "$FAILED"
