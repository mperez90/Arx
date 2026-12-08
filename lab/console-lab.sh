#!/usr/bin/env bash
# Lab de la consola ligera (W10) con tres VMs Lima de verdad: la consola como servicio en arx-attacker (sin root, su
# propio usuario) y dos servidores protegidos (Ubuntu 24.04 y Debian 13) con el paquete de este árbol:
#   1. paquete en las tres; `arx console init`; emparejar con código de un solo uso y certificado fijado;
#   2. la pantalla (desde este Mac por el reenvío de Lima): acceso con el TOTP de la consola; los dos servidores;
#   3. un fichero con HTML en su nombre en /etc/cron.d: el incidente llega a la pantalla y Chrome lo pinta como texto
#      (sin <img>, sin script ejecutado, con CSP);
#   4. acciones: apagadas hasta activarlas en el servidor; bloquear una IP (sin código); deshacerlo con el código
#      TOTP de ESE servidor; el mismo código otra vez, rechazado;
#   5. un servidor congelado (SIGSTOP): la consola lo ve callado;
#   6. 5 códigos malos: nadie entra durante 15 min.
#   bash lab/console-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
CON=${ARX_CONSOLE_VM:-arx-attacker}
AGENTS=(arx-victim arx-deb13)
WPORT=18445
UPORT=18446
UI="http://127.0.0.1:$UPORT"
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
on() { local m=$1; shift; limactl shell "$m" sudo env ARX_LANG=en bash -c "$1"; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
C=$(limactl shell "$CON" hostname -I | awk '{print $1}')
URL="https://$C:$WPORT"
W=$(mktemp -d)
BLOCK_IP=203.0.113.77

cleanup() {
    for m in "${AGENTS[@]}"; do
        on "$m" "kill -CONT \$(systemctl show -p MainPID --value arx) 2>/dev/null
            nft delete element inet arx block_ipv4 { $BLOCK_IP } 2>/dev/null
            systemctl stop arxlab-xss 2>/dev/null; rm -f '/tmp/<img src=x onerror=window.__xss=1>' /var/lib/arx/notify_mute.json
            python3 - <<'PY'
import json, os
p = '/etc/arx/config.json'
c = json.load(open(p))
w = c.get('witness') or {}
w['targets'] = [t for t in w.get('targets') or [] if ':$WPORT' not in t.get('url', '')]
if os.path.exists('/var/tmp/arxlab-console.word'):
    orig = json.load(open('/var/tmp/arxlab-console.word'))
    if orig:
        c['auth_word'] = orig
    else:
        c.pop('auth_word', None)
    os.unlink('/var/tmp/arxlab-console.word')
c.pop('console', None)
if os.path.exists('/var/tmp/arxlab-console.interval'):
    v = open('/var/tmp/arxlab-console.interval').read().strip()
    if v: w['interval_s'] = int(v)
    else: w.pop('interval_s', None)
    os.unlink('/var/tmp/arxlab-console.interval')
c['witness'] = w
json.dump(c, open(p, 'w'), indent=2)
PY
            systemctl restart arx" >/dev/null 2>&1
    done
    on "$CON" "systemctl disable --now arx-witness 2>/dev/null; rm -f /etc/systemd/system/arx-witness.service
        systemctl daemon-reload; rm -rf /var/lib/arx-witness /etc/arx/witness-credentials; userdel arx-witness 2>/dev/null
        DEBIAN_FRONTEND=noninteractive dpkg -P arx >/dev/null 2>&1; true" >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT

step "1. el paquete de este árbol en la consola ($CON, $C) y en ${AGENTS[*]}"
for m in "$CON" "${AGENTS[@]}"; do
    on "$m" "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc"
    git archive HEAD src packaging | limactl shell "$m" sudo tar xf - -C /tmp/arxsrc
    on "$m" "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq auditd >/dev/null 2>&1"
    check "$m: paquete construido e instalado" on "$m" "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
        DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1"
done
on "$CON" "systemctl disable --now arx >/dev/null 2>&1; true"        # la consola no es un servidor protegido aquí
on "$CON" "arx console init --listen 0.0.0.0:$WPORT --ui 127.0.0.1:$UPORT" > "$W/init.txt" 2>&1
PIN=$(sed -n 's/.*certificate pin: \([0-9a-f]\{64\}\).*/\1/p' "$W/init.txt" | head -1)
SECRET=$(sed -n 's/.*otpauth:.*secret=\([A-Z2-7]*\).*/\1/p' "$W/init.txt" | head -1)
check "consola instalada como servicio (usuario arx-witness, sin root)" on "$CON" "systemctl is-active -q arx-witness && \
    test \$(stat -c %U /var/lib/arx-witness) = arx-witness && systemctl show -p User --value arx-witness | grep -q arx-witness"
check "el pin y el código de acceso, una sola vez" test -n "$PIN" -a -n "$SECRET"
check "el secreto nunca en el journal" on "$CON" "! journalctl -u arx-witness --no-pager | grep -q '$SECRET'"
check "la pantalla solo en 127.0.0.1" on "$CON" "ss -ltnH | grep -q '127.0.0.1:$UPORT' && ! ss -ltnH | grep -q '0.0.0.0:$UPORT'"
for m in "${AGENTS[@]}"; do
    CODE=$(on "$CON" "arx console pair --url $URL" | sed -n 's/.*(15 minutes): \([A-Z0-9-]*\).*/\1/p')
    # latido cada 15 s y la palabra «labword» durante el lab (lo de antes se guarda y se repone al terminar)
    on "$m" "python3 - <<'PY'
import json, sys
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config
p = '/etc/arx/config.json'
c = json.load(open(p))
open('/var/tmp/arxlab-console.interval', 'w').write(str((c.get('witness') or {}).get('interval_s') or ''))
json.dump(c.get('auth_word'), open('/var/tmp/arxlab-console.word', 'w'))
c.setdefault('witness', {})['interval_s'] = 15
c['auth_word'] = config.hash_word('labword')
json.dump(c, open(p, 'w'), indent=2)
PY"
    check "$m: emparejado con la consola" on "$m" "arx witness add $URL --pin $PIN --code $CODE | grep -qi paired && \
        systemctl restart arx"
done

step "2. la pantalla, desde este Mac (127.0.0.1:$UPORT por Lima)"
login() {   # → cookie en $W/cookie, CSRF en $W/csrf
    python3 - "$UI" "$SECRET" "$W" <<'PY'
import base64, hashlib, hmac, json, struct, sys, time, urllib.request
ui, secret, w = sys.argv[1:4]
key = base64.b32decode(secret)
h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
o = h[-1] & 15
code = str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)
req = urllib.request.Request(ui + "/api/login", data=json.dumps({"code": code}).encode(), method="POST",
                             headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=10) as r:
    open(f"{w}/cookie", "w").write(r.headers["Set-Cookie"].split(";")[0].split("=", 1)[1])
    open(f"{w}/csrf", "w").write(json.loads(r.read())["csrf"])
PY
}
api() {    # api GET|POST ruta [cuerpo]
    python3 - "$UI" "$W" "$@" <<'PY'
import json, sys, urllib.error, urllib.request
ui, w, method, path = sys.argv[1:5]
body = sys.argv[5].encode() if len(sys.argv) > 5 else None
h = {"Cookie": "arx_console=" + open(f"{w}/cookie").read(), "X-Arx-CSRF": open(f"{w}/csrf").read()}
if body is not None:
    h["Content-Type"] = "application/json"
try:
    with urllib.request.urlopen(urllib.request.Request(ui + path, data=body, method=method, headers=h), timeout=10) as r:
        print(r.read().decode())
except urllib.error.HTTPError as e:
    print(e.read().decode()); sys.exit(1)
PY
}
export -f login api      # las comprobaciones con `bash -c` las necesitan
export UI W
check "la pantalla responde por el túnel de Lima" waitfor 30 curl -sf "$UI/"
check "sin sesión, nada" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' $UI/api/fleet) = 401"
check "otro Host (DNS rebinding), fuera" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' $UI/) = 421"
check "acceso con el código TOTP de la consola" login
check "los dos servidores en la flota" waitfor 90 bash -c "api GET /api/fleet | python3 -c \"
import json,sys; h=json.load(sys.stdin)['hosts']; sys.exit(0 if len([x for x in h if x['status']=='ok'])==2 else 1)\""
AID=$(api GET /api/fleet | python3 -c "import json,sys; print([h['id'] for h in json.load(sys.stdin)['hosts']
      if 'victim' in h['host']][0])")

step "3. HTML en el nombre de un programa: la pantalla lo pinta como texto (Chrome de verdad)"
# un ejecutable nuevo con HTML en su nombre, como servicio: «nuevo en executables» en el barrido siguiente
on "${AGENTS[0]}" "cp /usr/bin/sleep '/tmp/<img src=x onerror=window.__xss=1>'; systemctl stop arxlab-xss 2>/dev/null
    systemd-run -q --unit=arxlab-xss --collect '/tmp/<img src=x onerror=window.__xss=1>' 300"
check "el incidente llega a la consola" waitfor 120 bash -c "api GET '/api/incidents?id=$AID&sev=low' | grep -q 'onerror=window.__xss=1'"
check "el JSON lo lleva escapado" bash -c "! api GET '/api/incidents?id=$AID&sev=low' | grep -q '<img'"
check "Chrome: texto, sin <img>, sin script ejecutado, con CSP" node lab/console/dom_check.mjs "$UI" "$(cat "$W/cookie")" \
    "$AID" "<img src=x onerror=window.__xss=1>"

step "4. acciones: las decide el servidor, con su propio código"
check "apagadas hasta activarlas allí" bash -c "! api POST /api/action '{\"id\":\"$AID\",\"action\":\"block\",\"ref\":\"$BLOCK_IP\",\"code\":\"\"}'"
on "${AGENTS[0]}" "printf 'labword\n' | arx console actions on" > "$W/actions.txt" 2>&1
check "activadas con la palabra" grep -qi "actions from" "$W/actions.txt"
HSECRET=$(on "${AGENTS[0]}" "python3 -c \"import json; print(json.load(open('/etc/arx/secrets.json'))['telegram_totp'])\"")
hcode() { python3 -c "
import base64,hashlib,hmac,struct,time,sys
k=base64.b32decode('$HSECRET'); h=hmac.new(k,struct.pack('>Q',int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15
print(str((struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%10**6).zfill(6))"; }
check "la consola lo ve (en el siguiente latido)" waitfor 40 bash -c "api GET '/api/host?id=$AID' | grep -q '\"actions\": true'"
check "bloquear una IP (endurece: sin código)" api POST /api/action "{\"id\":\"$AID\",\"action\":\"block\",\"ref\":\"$BLOCK_IP\",\"code\":\"\"}"
check "el servidor la bloqueó" waitfor 40 on "${AGENTS[0]}" "nft list set inet arx block_ipv4 | grep -q $BLOCK_IP"
CODE1=$(hcode)
check "deshacerlo con el código de ESE servidor" api POST /api/action "{\"id\":\"$AID\",\"action\":\"undo\",\"ref\":\"$BLOCK_IP\",\"code\":\"$CODE1\"}"
check "el servidor lo deshizo" waitfor 40 on "${AGENTS[0]}" "! nft list set inet arx block_ipv4 | grep -q $BLOCK_IP"
api POST /api/action "{\"id\":\"$AID\",\"action\":\"mute\",\"ref\":\"1\",\"code\":\"$CODE1\"}" >/dev/null
check "el mismo código otra vez: rechazado por el servidor" waitfor 60 bash -c "api GET '/api/host?id=$AID' | python3 -c \"
import json,sys; r=json.load(sys.stdin)['results']; sys.exit(0 if r and not r[-1]['ok'] else 1)\""
check "y el servidor lo anotó" on "${AGENTS[0]}" "grep -q console_action_refused /var/lib/arx/incidents.jsonl"

step "5. un servidor congelado: la consola lo ve callado"
on "${AGENTS[1]}" "kill -STOP \$(systemctl show -p MainPID --value arx)"
check "callado en la flota" waitfor 240 bash -c "api GET /api/fleet | python3 -c \"
import json,sys; sys.exit(0 if any(h['status']=='silent' for h in json.load(sys.stdin)['hosts']) else 1)\""
check "y en las alertas del testigo" bash -c "api GET /api/witness | grep -qi silent"
on "${AGENTS[1]}" "kill -CONT \$(systemctl show -p MainPID --value arx)"

step "6. 5 códigos malos: nadie entra en 15 minutos"
for _ in 1 2 3 4 5; do curl -s -o /dev/null -H 'Content-Type: application/json' -d '{"code":"000000"}' "$UI/api/login"; done
check "bloqueado, también con el código bueno" bash -c "! login 2>/dev/null"

echo
echo "console-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
