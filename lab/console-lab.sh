#!/usr/bin/env bash
# Lab de la consola ligera (W10), puesto al día para 0.1.2, en UNA VM Lima (por defecto cobr-d13, Debian 13): el
# servidor protegido (con cuentas, como lo deja `arx setup`) y la consola en la misma máquina, nginx delante con TLS y un
# Telegram falso. Con el paquete de este árbol:
#   1. paquete; servidor con su superadmin; consola como servicio (usuario arx-witness, pantalla solo en 127.0.0.1);
#      nginx delante: 8443 bien puesto (Host, X-Forwarded-Proto, X-Forwarded-For), 8444 sin «proxy_set_header Host»;
#   2. entrar: el código solo, nunca; clave de la consola + código por el túnel (cookie sin Secure) y por nginx (con
#      Secure); una passkey dada de alta con el código de un solo uso de `arx console passkey`, y entrar con ella;
#   3. el proxy: un nombre de fuera sin X-Forwarded-Proto → 421 con pista;
#   4. el freno por dirección: los fallos de una IPv6 hacen esperar a todo su /64, no a otro /64;
#   5. el freno global: 100 fallos desde fuera (cada uno de otra dirección) frenan la entrada de fuera; por el túnel
#      se sigue entrando; una clave nueva lo quita;
#   6. con --behind-tls, un proxy que manda «Host: 127.0.0.1» se dice, y nginx bien puesto sigue entrando;
#   7. confirmaciones: la consola actúa como su propio subadmin; bloquear endurece (sin código); deshacer es una
#      petición que se confirma en el servidor (arx confirm);
#   8. lo que pide Telegram se confirma en la consola con el código de la cuenta de la consola (con la pantalla
#      abierta, el servidor late cada 10 s y el código llega antes de caducar);
#   9. y al revés: «Deshacer» en la consola es una petición que se confirma en Telegram con /confirm y el código de la
#      cuenta del chat.
# Lo que necesita dos máquinas o un navegador (la consola en otra, el congelado de un servidor visto desde fuera,
# Chrome pintando HTML como texto, passkeys de verdad detrás de Caddy y nginx) queda en DevelopDocs (pasos del lab de
# campo, en coord/0.1.2-cuentas-diseno.md).
#   bash lab/console-lab.sh           (ARX_LAB_VM=otra para usar otra VM; ARX_LAB_KEEP=1 para dejarla encendida)
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-cobr-d13}
WPORT=18445
UPORT=18446
ACCT=labadmin
KEY="una clave larga del laboratorio"
CPW="la clave de la consola del laboratorio"
CSUB=con-ops
CKEY="una clave larga de la consola del laboratorio"
TG=tg-ops
TGKEY="una clave larga del chat del laboratorio"
BLOCK_IP=203.0.113.77
PASS=0; FAIL=0
W=$(mktemp -d)
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
on() { limactl shell "$VM" sudo env ARX_LANG=en bash -c "$1"; }
cl() { on "cd /tmp/arxsrc && python3 lab/console/client.py $*"; }
# el campo de la última línea JSON que imprime el cliente
js() { python3 -c "import json,sys; d=json.loads(sys.stdin.read().strip().splitlines()[-1]); print($1)"; }
# un código NUEVO de una cuenta (cada código vale una sola vez): si ya se usó el de esta ventana, se espera a la otra
fresh() {
    local who=$1 w; w=$(( $(date +%s) / 30 ))
    if [ "$w" = "$(cat "$W/win-$who" 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
    echo "$w" > "$W/win-$who"
    # 0.1.2 (revisión de L3): el secreto ya no está en secrets.json en cuanto el gate lo tiene; se toma como lo haría la
    # persona (el fichero de alta de `arx setup`) o de lo que el lab guardó al dar de alta al subadmin
    on "python3 -c \"import base64,time,json,hmac,hashlib,struct,os,re
s=(json.load(open('/etc/arx/secrets.json')).get('accounts_totp') or {}).get('$who') or ''
if not s and os.path.exists('/root/lab-totp-$who'): s=open('/root/lab-totp-$who').read().strip()
if not s and os.path.exists('/etc/arx/enroll-$who.txt'): s=re.search('secret=([A-Z2-7]+)', open('/etc/arx/enroll-$who.txt').read()).group(1)
k=base64.b32decode(s)
h=hmac.new(k,struct.pack('>Q',int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15
print(str((struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%10**6).zfill(6))\""
}
# lo que pide la cuenta del lab: su nombre, su clave y su código, por la entrada estándar
acct() { local c; c=$(fresh "$ACCT"); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_LANG=en ARX_ACCOUNT="$ACCT" arx "$@" 2>&1; }
# un subadmin: la cuenta del lab lo invita y él completa su alta (su clave y su autenticador)
subadmin() {
    local name=$1 key=$2 perms=$3 enr
    enr=$(acct account invite "$name" --role subadmin --perms "$perms" | sed -nE 's/.*\(valid 48 h, once\): ([A-Z0-9-]+).*/\1/p')
    on "python3 - <<'PY'
import base64, sys, time
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import accounts, totp
ok, why, secret, seed = accounts.enroll('$name', '$enr', '$key')
assert ok, why
import os
fd = os.open('/root/lab-totp-$name', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, secret.encode()); os.close(fd)
print(accounts.check_code('$name', totp._code(base64.b32decode(secret), int(time.time() // 30)), perm='activate'))
PY" >/dev/null
    date +%s | awk '{print int($1/30)}' > "$W/win-$name"     # ese código ya se usó para activarla
}

# la VM sin Arx, sin la consola, sin nginx y sin el Telegram falso (al acabar, y al empezar si una pasada anterior se
# cortó a medias: el Mac se reinició con el lab en marcha y la VM quedó con todo instalado)
wipe() {
    # quitar Arx con su permiso (lo que haría su dueño): authorize-upgrade, service uninstall y el paquete
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && test -s /etc/arx/secrets.json" >/dev/null 2>&1 \
        && acct authorize-upgrade --remove >/dev/null 2>&1
    on "systemctl disable --now arx-witness >/dev/null 2>&1; rm -f /etc/systemd/system/arx-witness.service
        pkill -f '[f]ake-telegram'; arx service uninstall >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq arx >/dev/null 2>&1; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ el paquete no se quitó con su permiso (se fuerza)'"
    # y, pase lo que pase, la VM como estaba
    on "systemctl disable --now arx arx-gate arx-firewall arx-revive.timer >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive dpkg -P --force-all arx >/dev/null 2>&1
        rm -f /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer /etc/systemd/system/arx-maintenance.slice
        rm -rf /etc/systemd/system/arx.service.d; systemctl daemon-reload
        rm -rf /var/lib/arx-witness /etc/arx /var/lib/arx /usr/lib/arx /run/arx /tmp/arxsrc /root/answers.json /tmp/arxlab-s* /root/lab-totp-*
        userdel arx-witness 2>/dev/null; groupdel arx-witness 2>/dev/null; nft delete table inet arx 2>/dev/null
        rm -f /etc/audit/rules.d/50-arx.rules
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq nginx-light nginx-common nginx 'libnginx-mod-*' >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get autoremove -y -qq >/dev/null 2>&1
        rm -rf /etc/nginx; true" >/dev/null 2>&1
    on "dpkg -l arx 2>/dev/null | grep -q '^.[iU]' && echo '  ⚠ arx sigue instalado' || echo '  la VM queda sin Arx'"
}
cleanup() {
    step "limpieza"
    wipe
    rm -rf "$W"
    if [ "${ARX_LAB_KEEP:-0}" != 1 ]; then limactl stop "$VM" >/dev/null 2>&1 && echo "  $VM parada"; fi
}
trap cleanup EXIT

step "1. el paquete de este árbol en $VM; el servidor con su superadmin; la consola como servicio"
limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1
if on "dpkg -l arx nginx-light 2>/dev/null | grep -q '^.[iU]' || test -e /var/lib/arx-witness" >/dev/null 2>&1; then
    echo "  restos de una pasada anterior: se limpian primero"; wipe
fi
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --exclude __pycache__ -cf - src packaging lab/console \
    lab/systemd/fake-telegram.py \
    tests/test_0112_cuentas_passkeys.py tests/vectors \
    | limactl shell "$VM" sudo bash -c 'rm -rf /tmp/arxsrc && mkdir -p /tmp/arxsrc && tar xf - -C /tmp/arxsrc 2>/dev/null'
# apt (no dpkg -i): el paquete depende de auditd
check "paquete construido e instalado" on "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq ./dist/arx_all.deb >/dev/null 2>&1 && \
    dpkg -l arx | grep -q '^ii'"
check "nginx instalado (el proxy del lab)" on "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq \
    nginx-light >/dev/null 2>&1"
on "umask 077; cat > /root/answers.json" <<JSON
{"lang": "en", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high",
 "ip_response": "block"}
JSON
on "arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json"
check "el superadmin existe" on "arx account | grep -q '$ACCT'"
on "arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1; arx service install >/dev/null 2>&1"
check "el guardián y el gate en marcha" waitfor 30 on "systemctl is-active -q arx && systemctl is-active -q arx-gate"
on "arx console init --listen 127.0.0.1:$WPORT --ui 127.0.0.1:$UPORT --host console.lab" > "$W/init.txt" 2>&1
PIN=$(sed -n 's/.*certificate pin: \([0-9a-f]\{64\}\).*/\1/p' "$W/init.txt" | head -1)
SECRET=$(sed -n 's/.*otpauth:.*secret=\([A-Z2-7]*\).*/\1/p' "$W/init.txt" | head -1)
on "systemctl restart arx-witness"
check "consola como servicio (usuario arx-witness, sin root)" waitfor 20 on "systemctl is-active -q arx-witness && \
    systemctl show -p User --value arx-witness | grep -q arx-witness"
check "el pin y el código de acceso" test -n "$PIN" -a -n "$SECRET"
# testigo: ss la ve escuchando en 127.0.0.1
check "la pantalla solo en 127.0.0.1" waitfor 20 on "ss -ltnH | grep -q '127.0.0.1:$UPORT' && ! ss -ltnH | grep -q '0.0.0.0:$UPORT'"
check "clave de la consola puesta" on "printf '%s\n%s\n' '$CPW' '$CPW' | arx console password | grep -q 'Console key set'"
# nginx: 8443 bien puesto; 8444 pasa X-Forwarded-For pero no Host (llega «127.0.0.1»: las passkeys no valdrían)
on "openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=console.lab -days 1 -keyout /etc/nginx/arxlab.key \
    -out /etc/nginx/arxlab.crt >/dev/null 2>&1
cat > /etc/nginx/conf.d/arxlab.conf <<'NGX'
server {
    listen 127.0.0.1:8443 ssl; server_name console.lab;
    ssl_certificate /etc/nginx/arxlab.crt; ssl_certificate_key /etc/nginx/arxlab.key;
    location / { proxy_pass http://127.0.0.1:$UPORT; proxy_set_header Host \$host;
                 proxy_set_header X-Forwarded-Proto https; proxy_set_header X-Forwarded-For \$remote_addr; }
}
server {
    listen 127.0.0.1:8444 ssl; server_name console.lab;
    ssl_certificate /etc/nginx/arxlab.crt; ssl_certificate_key /etc/nginx/arxlab.key;
    location / { proxy_pass http://127.0.0.1:$UPORT; proxy_set_header X-Forwarded-Proto https;
                 proxy_set_header X-Forwarded-For \$remote_addr; }
}
NGX
systemctl restart nginx"
check "nginx delante, con TLS" waitfor 10 on "ss -ltnH | grep -q 127.0.0.1:8443"

step "2. entrar: nunca con el código solo"
R=$(cl login --secret "$SECRET")
check "el código solo no abre la pantalla" test "$(echo "$R" | js 'd["body"].get("error")')" = bad
R=$(cl login --password "'$CPW'" --secret "$SECRET" --out /tmp/arxlab-s1)
check "clave + código por el túnel" test "$(echo "$R" | js 'd["status"]')" = 200
check "por el túnel, cookie sin Secure (http://localhost)" test "$(echo "$R" | js 'd["secure"]')" = False
sleep 31
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via nginx --out /tmp/arxlab-s2)
check "clave + código por nginx (Host, X-Forwarded-Proto, X-Forwarded-For)" test "$(echo "$R" | js 'd["status"]')" = 200
check "por nginx, cookie Secure" test "$(echo "$R" | js 'd["secure"]')" = True
PKC=$(on "arx console passkey" | sed -nE 's/.*([0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}).*/\1/p' | head -1)
check "el código de alta de una passkey" test -n "$PKC"
R=$(cl passkey enroll --code "$PKC" --out /tmp/arxlab-s3)
check "passkey dada de alta (con PIN o huella: verificación de usuario)" test "$(echo "$R" | js 'd["status"]')" = 200
R=$(cl passkey login --out /tmp/arxlab-s4)
check "y se entra con ella" test "$(echo "$R" | js 'd["status"]')" = 200
R=$(cl passkey enroll --code "$PKC")
check "el código de alta no vale dos veces" test "$(echo "$R" | js 'd["status"]')" != 200

step "3. el proxy"
R=$(cl get /api/session --via noproto)
check "un nombre de fuera sin X-Forwarded-Proto: 421" test "$(echo "$R" | js 'd["status"]')" = 421
check "con una pista" bash -c "echo '$R' | grep -q X-Forwarded-Proto"

step "4. el freno por dirección: una IPv6 cuenta por su /64"
sleep 31     # el código de esta ventana ya se usó al entrar por nginx
for _ in 1 2 3 4; do cl login --password "'no es la clave de verdad'" --code 000000 --via outside --xff 2001:db8:a:b::1 \
    >/dev/null; done
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via outside --xff 2001:db8:a:b::2)
check "otra dirección del mismo /64 espera, aun con la clave y el código buenos" \
    test "$(echo "$R" | js 'd["body"].get("error")')" = wait
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via outside --xff 2001:db8:a:c::1 --out /tmp/arxlab-s4b)
check "otro /64 entra (el código no se gastó en la espera)" test "$(echo "$R" | js 'd["status"]')" = 200

step "5. el freno global: 100 fallos desde fuera"
cl brake --n 100 > "$W/brake.txt"
sleep 31
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via outside --xff 192.0.2.200)
check "desde fuera, ni con la clave y el código buenos (frenado)" test "$(echo "$R" | js 'd["body"].get("error")')" = closed
sleep 31
R=$(cl login --password "'$CPW'" --secret "$SECRET" --out /tmp/arxlab-s5)
check "por el túnel se sigue entrando" test "$(echo "$R" | js 'd["status"]')" = 200
check "una clave nueva quita el freno" on "printf '%s\n%s\n' '$CPW' '$CPW' | arx console password | grep -q 'Console key set'"
sleep 31
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via outside --xff 192.0.2.201)
check "y desde fuera se vuelve a entrar" test "$(echo "$R" | js 'd["status"]')" = 200

step "6. --behind-tls: un proxy que manda «Host: 127.0.0.1» se dice"
on "arx console init --listen 127.0.0.1:$WPORT --ui 127.0.0.1:$UPORT --host console.lab --behind-tls >/dev/null 2>&1
    systemctl restart arx-witness"
waitfor 20 on "ss -ltnH | grep -q 127.0.0.1:$UPORT"
R=$(cl get /api/session --via badproxy)
check "la pantalla lo avisa (proxy_host)" test "$(echo "$R" | js 'd["body"].get("proxy_host")')" = True
sleep 31
R=$(cl login --password "'$CPW'" --secret "$SECRET" --via nginx --out /tmp/arxlab-s6)
check "nginx bien puesto sigue entrando" test "$(echo "$R" | js 'd["status"]')" = 200

step "7. confirmaciones: la consola actúa como su propio subadmin"
PCODE=$(on "arx console pair --url https://127.0.0.1:$WPORT" | sed -n 's/.*(15 minutes): \([A-Z0-9-]*\).*/\1/p')
R=$(printf '%s\n' "$PCODE" | limactl shell "$VM" sudo env ARX_LANG=en arx witness add "https://127.0.0.1:$WPORT" --pin "$PIN" --code-stdin 2>&1)
check "arx witness add" bash -c "echo \"$R\" | grep -qi paired"
on "systemctl restart arx"
subadmin "$CSUB" "$CKEY" read,operate,decide,maintain
acct account channel console "$CSUB" >/dev/null
check "la consola actúa como $CSUB" on "arx account | grep -q 'console acts as $CSUB'"
R=$(acct console actions on)
check "acciones activadas en el servidor (con la cuenta del lab)" bash -c "echo \"$R\" | grep -qi 'actions from'"
sleep 31
cl login --password "'$CPW'" --secret "$SECRET" --via nginx --out /tmp/arxlab-s7 >/dev/null
fleet_ok() { cl get /api/fleet --session /tmp/arxlab-s7 --via nginx | js 'sum(1 for h in d["body"]["hosts"] if h["status"]=="ok")' | grep -q '^1$'; }
check "el servidor en la flota" waitfor 180 fleet_ok
AID=$(cl get /api/fleet --session /tmp/arxlab-s7 --via nginx | js 'd["body"]["hosts"][0]["id"]')
host_actions() { cl get "'/api/host?id=$AID'" --session /tmp/arxlab-s7 --via nginx | grep -q '"actions": true'; }
check "la consola ve que puede actuar" waitfor 120 host_actions
R=$(cl post /api/action "'{\"id\":\"$AID\",\"action\":\"block\",\"ref\":\"$BLOCK_IP\",\"code\":\"\"}'" --session /tmp/arxlab-s7 --via nginx)
check "bloquear una IP (endurece: sin código)" test "$(echo "$R" | js 'd["status"]')" = 200
check "el servidor la bloqueó" waitfor 150 on "nft list set inet arx block_ipv4 | grep -q $BLOCK_IP"
R=$(cl post /api/action "'{\"id\":\"$AID\",\"action\":\"undo\",\"ref\":\"$BLOCK_IP\",\"code\":\"\"}'" --session /tmp/arxlab-s7 --via nginx)
check "deshacerlo, sin código: se pide" test "$(echo "$R" | js 'd["status"]')" = 200
CID=""
find_req() { CID=$(on "arx confirm" | grep -oE '^\s+[0-9a-f]{6}\s' | head -1 | tr -d ' '); [ -n "$CID" ]; }
check "en el servidor queda una petición (arx confirm)" waitfor 150 find_req
check "y el bloqueo sigue (no se hizo nada)" on "nft list set inet arx block_ipv4 | grep -q $BLOCK_IP"
R=$(acct confirm "$CID")
# testigo: nft lista el conjunto (si no, «no está la IP» no dice nada)
check "confirmada en el servidor con la cuenta del lab" waitfor 30 on "s=\$(nft list set inet arx block_ipv4) && ! grep -q $BLOCK_IP <<<\"\$s\""

step "8. lo que pide Telegram se confirma en la consola, con el código de la cuenta de la consola"
on "nohup python3 /tmp/arxsrc/lab/systemd/fake-telegram.py >/dev/null 2>&1 &"
on "python3 - <<'PY'
import json, sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config
c = config.load_config_disk() or {}
c['notify'] = {**(c.get('notify') or {}), 'telegram_chat_id': '4242', 'telegram_interactive': True,
               'telegram_api': 'http://127.0.0.1:8081', 'min_sev': 'high'}
config.save_config(c)
s = config.load_secrets()
s['telegram_bot_token'] = 'T'
config.save_secrets(s)
PY"
c=$(fresh "$ACCT"); printf '%s\n%s\ny\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_LANG=en ARX_ACCOUNT="$ACCT" \
    arx protect adopt >/dev/null 2>&1      # lo de arriba se escribió a mano: el dueño lo hace suyo
subadmin "$TG" "$TGKEY" read,operate,decide,maintain
acct account channel telegram "$TG" >/dev/null
on "systemctl restart arx"
waitfor 30 on "systemctl is-active -q arx"
sleep 10
tg_said() { on "curl -s http://127.0.0.1:8081/sent" | grep -q "$1"; }
TC=$(fresh "$TG")
on "curl -s -X POST -d '{\"chat\": 4242, \"text\": \"/mute 1 $TC\"}' http://127.0.0.1:8081/inject >/dev/null"
check "silenciar desde el chat queda como petición" waitfor 60 tg_said "Asked, not done yet"
TID=$(on "curl -s http://127.0.0.1:8081/sent" | grep -oE 'sudo arx confirm [0-9a-f]{6}' | tail -1 | awk '{print $4}')
# la pantalla abierta, como la tendría quien va a confirmar (refresca cada 15 s): el servidor pasa a volver cada 10 s y
# el código llega antes de caducar
for _ in 1 2 3 4 5; do cl get /api/fleet --session /tmp/arxlab-s7 --via nginx >/dev/null; sleep 15; done
CC=$(fresh "$CSUB")
R=$(cl post /api/action "'{\"id\":\"$AID\",\"action\":\"confirm\",\"ref\":\"$TID\",\"code\":\"$CC\"}'" --session /tmp/arxlab-s7 --via nginx)
check "Confirmar en la consola, con el código de $CSUB" test "$(echo "$R" | js 'd["status"]')" = 200
if waitfor 150 on "test -s /var/lib/arx/notify_mute.json"; then pass "el servidor lo confirma y silencia"; else
    fail "el servidor lo confirma y silencia"
    echo "    resultados que la consola recibió:"
    cl get "'/api/host?id=$AID'" --session /tmp/arxlab-s7 --via nginx | js 'd["body"].get("results")' | cut -c1-600
    echo "    peticiones en el servidor:"; on "arx confirm" | head -5
    echo "    registro:"; on "grep -E 'confirm|console_action' /var/lib/arx/incidents.jsonl | tail -4 | cut -c1-400"
fi

step "9. lo que pide la consola se confirma en Telegram, con el código de la cuenta del chat"
BLOCK_IP2=203.0.113.78
R=$(cl post /api/action "'{\"id\":\"$AID\",\"action\":\"block\",\"ref\":\"$BLOCK_IP2\",\"code\":\"\"}'" --session /tmp/arxlab-s7 --via nginx)
check "bloquear otra IP desde la consola" waitfor 90 on "nft list set inet arx block_ipv4 | grep -q $BLOCK_IP2"
R=$(cl post /api/action "'{\"id\":\"$AID\",\"action\":\"undo\",\"ref\":\"$BLOCK_IP2\",\"code\":\"\"}'" --session /tmp/arxlab-s7 --via nginx)
check "deshacerla desde la consola, sin código: se pide" test "$(echo "$R" | js 'd["status"]')" = 200
CID2=""
tg_req() { CID2=$(on "curl -s http://127.0.0.1:8081/sent" | grep -oE 'sudo arx confirm [0-9a-f]{6}' | awk '{print $4}' \
    | grep -v "^$TID$" | tail -1); [ -n "$CID2" ]; }
check "la petición de la consola llega al chat" waitfor 90 tg_req
check "y el bloqueo sigue (no se hizo nada)" on "nft list set inet arx block_ipv4 | grep -q $BLOCK_IP2"
TC2=$(fresh "$TG")
on "curl -s -X POST -d '{\"chat\": 4242, \"text\": \"/confirm $CID2 $TC2\"}' http://127.0.0.1:8081/inject >/dev/null"
# testigo: nft lista el conjunto
check "/confirm en Telegram con el código de $TG: la IP queda libre" waitfor 60 \
    on "s=\$(nft list set inet arx block_ipv4) && ! grep -q $BLOCK_IP2 <<<\"\$s\""

echo
echo "console-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
