#!/usr/bin/env bash
# Lab de la fase 5 (W11 exportación, E7 botones, E6 excepciones), con el servicio real en una VM Lima:
#   receptores de verdad: rsyslog en otra VM (UDP JSON, TCP CEF, TLS JSON con SD), y en el Mac (host.lima.internal):
#   webhook HTTPS firmado, SMTP con TLS y un Telegram falso que «pulsa» botones; node_exporter en la propia VM.
#   1. paquete de este árbol instalado en la VM; cada destino añadido manda su evento de prueba;
#   2. un fichero nuevo en /etc/cron.d llega a todos los destinos en segundos (ATT&CK T1053.003, firma válida, SD,
#      CEF, node_exporter lo publica) y su alerta trae botones: «Autorizar» (reversible, sin código) lo deshace;
#   3. un escaneo de puertos desde el atacante: Arx lo bloquea; «Deshacer» pide el código; con él, desbloqueado; lo
#      que no pudo salir mientras tanto hacia el atacante sale después (el registro es la cola).
#
#   bash lab/export-lab.sh        ARX_LIMA_VM=arx-deb13 ARX_LIMA_RX=arx-attacker bash lab/export-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VM:-arx-deb13}
RX=${ARX_LIMA_RX:-arx-attacker}
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
vm() { limactl shell "$VM" sudo bash -c "$1"; }
rx() { limactl shell "$RX" sudo bash -c "$1"; }
# espera hasta $1 segundos a que la orden del resto salga bien
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

WORK=$(mktemp -d)
RECV=
RXIP=$(limactl shell "$RX" bash -c "ip -4 -o addr show | awk '\$4 ~ /^192\\.168\\./ {sub(\"/.*\",\"\",\$4); print \$4; exit}'")
VMIP=$(limactl shell "$VM" bash -c "ip -4 -o addr show | awk '\$4 ~ /^192\\.168\\./ {sub(\"/.*\",\"\",\$4); print \$4; exit}'")
[ -n "$RXIP" ] && [ -n "$VMIP" ] || { echo "no lab addresses ($RX=$RXIP $VM=$VMIP)"; exit 2; }
TG="http://127.0.0.1:28081"
CHAT=4242

cleanup() {
    [ -n "$RECV" ] && { kill "$RECV" 2>/dev/null; wait "$RECV" 2>/dev/null; }
    vm "cp -a /root/arx-export-lab/config.json /etc/arx/config.json 2>/dev/null
        cp -a /root/arx-export-lab/secrets.json /etc/arx/secrets.json 2>/dev/null
        rm -f /etc/cron.d/arx-export-lab /etc/arx/lab-ca.pem; rm -rf /var/log/arx/events.json*
        systemctl reset-failed arx; systemctl restart arx" >/dev/null 2>&1
    rx "rm -f /etc/rsyslog.d/90-arxlab.conf; rm -rf /etc/rsyslog.d/arxlab /var/log/arxlab; systemctl restart rsyslog" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

step "0. certificados del lab, receptores y TOTP"
# RSA y -sha256: el openssl de macOS (LibreSSL) firma con SHA-1 por defecto y sus claves EC llevan parámetros
# explícitos; Python, OpenSSL 3 y gnutls rechazan las dos cosas
openssl req -x509 -sha256 -newkey rsa:2048 -nodes -days 1 -subj "/CN=Arx lab CA" \
    -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
mkcert() {   # $1 nombre, $2 subjectAltName
    openssl req -sha256 -newkey rsa:2048 -nodes -subj "/CN=$1" \
        -keyout "$WORK/$1.key" -out "$WORK/$1.csr" >/dev/null 2>&1
    # Python 3.13 verifica en modo estricto: el certificado del servidor tiene que nombrar a su CA (AKI)
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' \
        "$2" > "$WORK/$1.ext"
    openssl x509 -req -sha256 -in "$WORK/$1.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 1 \
        -extfile "$WORK/$1.ext" -out "$WORK/$1.pem" >/dev/null 2>&1
}
mkcert host "DNS:host.lima.internal"
mkcert rx "DNS:arx-rx,IP:$RXIP"
check "CA y certificados del lab" test -s "$WORK/host.pem" -a -s "$WORK/rx.pem"
python3 lab/export/receivers.py "$WORK" > "$WORK/receivers.log" 2>&1 &
RECV=$!
check "receptores del Mac en marcha" waitfor 10 grep -q ready "$WORK/receivers.log"
grep -q ready "$WORK/receivers.log" || sed 's/^/    /' "$WORK/receivers.log"
TOTP=$(PYTHONPATH=src python3 -c "from arx import totp; print(totp.new_secret())")
code() { PYTHONPATH=src python3 -c "import base64,time,sys; from arx import totp; print(totp._code(base64.b32decode(sys.argv[1]), int(time.time() // 30)))" "$TOTP"; }

step "1. rsyslog real en $RX (UDP, TCP, TLS)"
# los certificados donde el perfil de AppArmor de rsyslogd deja leer, y legibles para el usuario syslog
RXD=/etc/rsyslog.d/arxlab
rx "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq rsyslog-gnutls nmap >/dev/null 2>&1; mkdir -p $RXD /var/log/arxlab"
limactl shell "$RX" sudo tee $RXD/ca.pem < "$WORK/ca.pem" >/dev/null
limactl shell "$RX" sudo tee $RXD/rx.pem < "$WORK/rx.pem" >/dev/null
limactl shell "$RX" sudo tee $RXD/rx.key < "$WORK/rx.key" >/dev/null
limactl shell "$RX" sudo tee /etc/rsyslog.d/90-arxlab.conf >/dev/null <<'EOF'
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/arxlab/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/arxlab/rx.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/arxlab/rx.key")
template(name="arxlab" type="string" string="%pri% %app-name% %msgid% %structured-data% %msg%\n")
ruleset(name="arxlab_udp") { action(type="omfile" file="/var/log/arxlab/udp.log" template="arxlab") }
ruleset(name="arxlab_tcp") { action(type="omfile" file="/var/log/arxlab/tcp.log" template="arxlab") }
ruleset(name="arxlab_tls") { action(type="omfile" file="/var/log/arxlab/tls.log" template="arxlab") }
module(load="imudp")
module(load="imtcp" MaxSessions="50")
input(type="imudp" port="5514" ruleset="arxlab_udp")
input(type="imtcp" port="5515" ruleset="arxlab_tcp")
input(type="imtcp" port="6514" ruleset="arxlab_tls" StreamDriver.Name="gtls" StreamDriver.Mode="1"
      StreamDriver.AuthMode="anon")
EOF
rx "chown root:syslog $RXD/rx.key; chmod 0640 $RXD/rx.key; chmod 0644 $RXD/*.pem; chown syslog:adm /var/log/arxlab; systemctl restart rsyslog"
check "rsyslog escucha 5514/udp, 5515/tcp y 6514/tcp" waitfor 15 rx "ss -lun | grep -q ':5514 ' && ss -ltn | grep -q ':5515 ' && ss -ltn | grep -q ':6514 '"
rx "ss -ltn | grep -q ':6514 '" || rx "journalctl --no-pager _SYSTEMD_INVOCATION_ID=\$(systemctl show -p InvocationID --value rsyslog) | grep -i error | tail -4"

step "2. Arx de este árbol en $VM, con sus destinos"
vm "rm -rf /tmp/arxsrc; mkdir -p /tmp/arxsrc /root/arx-export-lab; cp -a /etc/arx/config.json /etc/arx/secrets.json /root/arx-export-lab/ 2>/dev/null; true"
git archive HEAD src packaging | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
check "paquete construido e instalado" vm "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i dist/arx_all.deb >/dev/null 2>&1 && systemctl is-active -q arx"
vm "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq prometheus-node-exporter auditd >/dev/null 2>&1"
limactl shell "$VM" sudo tee /etc/arx/lab-ca.pem < "$WORK/ca.pem" >/dev/null
# Telegram falso: el del Mac, con el bot en modo interactivo y un TOTP que el lab conoce
vm "python3 - <<'PY'
import json
c = json.load(open('/etc/arx/config.json'))
n = c.setdefault('notify', {})
n.update(telegram_chat_id='$CHAT', telegram_api='http://host.lima.internal:28081', telegram_interactive=True,
         min_sev='med')
json.dump(c, open('/etc/arx/config.json', 'w'), indent=1)
s = json.load(open('/etc/arx/secrets.json'))
s.update(telegram_bot_token='LABTOKEN0000', telegram_totp='$TOTP')
json.dump(s, open('/etc/arx/secrets.json', 'w'), indent=1)
PY"
add() { vm "cd / && arx export add $1 2>&1"; }
# el «✓ destino añadido» sale antes de la prueba: lo que cuenta es la línea del evento de prueba
delivered() { grep -Eq "evento de prueba entregado|test event delivered" <<<"$out" || { sed 's/^/    /' <<<"$out"; false; }; }
out=$(add "json file")
check "json: evento de prueba entregado" delivered
out=$(add "syslog rxudp --host $RXIP --port 5514 --transport udp")
check "syslog UDP: evento de prueba entregado" delivered
out=$(add "syslog rxtcp --host $RXIP --port 5515 --transport tcp --format cef")
check "syslog TCP CEF: evento de prueba entregado" delivered
out=$(add "syslog rxtls --host $RXIP --port 6514 --transport tls --ca /etc/arx/lab-ca.pem --server-name arx-rx --pen 32473")
check "syslog TLS: evento de prueba entregado" delivered
out=$(vm "echo https://host.lima.internal:28443/hook | arx export add webhook hook --url-stdin --hmac --ca /etc/arx/lab-ca.pem --min-sev info 2>&1")
check "webhook HTTPS: evento de prueba entregado" delivered
awk '/^    [A-Za-z0-9_-]{40,}$/ {print $1; exit}' <<<"$out" > "$WORK/hmac.key"
check "la clave de firma se enseña una vez" test -s "$WORK/hmac.key"
out=$(add "smtp mail --host host.lima.internal --port 28465 --security tls --from arx@lab.invalid --to ops@lab.invalid --ca /etc/arx/lab-ca.pem --digest 5 --min-sev high")
check "SMTP TLS: evento de prueba entregado" delivered
out=$(add "prometheus prom")
check "prometheus: fichero escrito" delivered
# testigo: config.json se lee y tiene el destino «hook» que se acaba de dar de alta (su URL va aparte, en secrets)
check "la URL del webhook no está en config.json" vm "python3 -c \"import json, sys; c = json.load(open('/etc/arx/config.json')); \
sys.exit(0 if any(s.get('name') == 'hook' for s in (c.get('export') or {}).get('sinks') or []) else 1)\" \
    && ! grep -q 'host.lima.internal:28443' /etc/arx/config.json"
# un lab repetible: lo que una pasada anterior decidió sobre el atacante (lo deshiciste → E5 no vuelve a actuar solo;
# bloqueado antes → la reaparición te pregunta) se olvida, como si fuera la primera vez
vm "systemctl stop arx; python3 - <<'PY'
import json
for path, key in (('/var/lib/arx/findings.json', None), ('/var/lib/arx/decisions.json', 'reverted')):
    try:
        d = json.load(open(path))
    except (OSError, ValueError):
        continue
    box = d.get(key, {}) if key else d
    for k in [k for k, v in box.items() if '$RXIP' in json.dumps(v)]:
        box.pop(k)
    json.dump(d, open(path, 'w'))
PY"
# el arranque que cuenta es este: el límite de systemd (10 en 10 min) lo pueden haber gastado otras pruebas
T0=$(vm "date +%s")
vm "systemctl reset-failed arx; systemctl restart arx"
check "el servicio arranca con los destinos y el bot" waitfor 60 vm "systemctl is-active -q arx && \
    journalctl -u arx --since @$T0 --no-pager | grep -Eq 'export.*[0-9] destino|export.*[0-9] destination'"
sleep 5

# el receptor se reinicia con las conexiones abiertas: lo que se escriba después no puede perderse en ellas
rx "systemctl restart rsyslog"
check "rsyslog vuelve tras reiniciarse" waitfor 15 rx "ss -ltn | grep -q ':6514 '"

step "3. un cron nuevo llega a todos los destinos (con rsyslog recién reiniciado)"
vm "printf '* * * * * root /usr/bin/true # arx export lab\n' > /etc/cron.d/arx-export-lab"
check "json (T1053.003)" waitfor 90 vm "grep -q 'T1053.003' /var/log/arx/events.json"
check "rsyslog UDP: RFC 5424 con MSGID integrity" waitfor 30 rx "grep -q ' arx integrity - {' /var/log/arxlab/udp.log"
check "rsyslog TCP: CEF (sin perderse en la conexión vieja)" waitfor 30 rx "grep -q 'CEF:0|Arx|Arx Core|.*|integrity|' /var/log/arxlab/tcp.log"
check "rsyslog TLS: SD arx@32473 con la técnica (sin perderse)" waitfor 30 rx "grep -q 'arx@32473.*mitre=\"T1053.003\"' /var/log/arxlab/tls.log"
check "webhook: llegó con firma válida" waitfor 30 python3 -c "
import json,sys
rows=[json.loads(l) for l in open('$WORK/webhook.jsonl')]
sys.exit(0 if any(r['sig_ok'] and (r['event'] or {}).get('kind')=='integrity' for r in rows) else 1)"
check "correo: llegó por TLS" waitfor 60 grep -q 'integrity' "$WORK/mail.jsonl"
check "node_exporter publica arx_events_total{kind=\"integrity\"}" waitfor 60 vm "curl -fsS localhost:9100/metrics | grep -q 'arx_events_total{kind=\"integrity\"'"
check "arx doctor: export al día" waitfor 30 vm "arx doctor 2>/dev/null | grep -E 'export' | grep -vq 'falla\|failing'"
check "Telegram: la alerta trae botones" waitfor 60 python3 -c "
import json,sys,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
sys.exit(0 if any('reply_markup' in m and 'cron' in m.get('text','') for m in sent) else 1)"
AUTH=$(python3 -c "
import json,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
for m in sent:
    for row in (m.get('reply_markup') or {}).get('inline_keyboard') or []:
        for b in row:
            if 'Autoriz' in b['text'] or 'Authoriz' in b['text']:
                print(b['callback_data']); raise SystemExit
")
check "botón «Autorizar» presente" test -n "$AUTH"
curl -fsS -X POST -d "{\"chat\": $CHAT, \"data\": \"$AUTH\"}" "$TG/press" >/dev/null
# testigo: /etc/cron.d está
check "«Autorizar» (reversible, sin código) devuelve el cron a como estaba" waitfor 60 vm "test -d /etc/cron.d && ! test -e /etc/cron.d/arx-export-lab"
check "Telegram recibió la respuesta y se quitaron los botones" waitfor 20 python3 -c "
import json,sys,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
m=[x['method'] for x in sent]
sys.exit(0 if 'answerCallbackQuery' in m and 'editMessageReplyMarkup' in m else 1)"
check "el registro dice quién lo decidió" vm "grep -q '\"kind\": \"operator_action\".*\"by\": \"telegram\"' /var/lib/arx/incidents.jsonl"

step "4. escaneo desde $RX: bloqueo, «Deshacer» con código y la cola se vacía después"
rx "nmap -Pn -sT -p 1-1500 --max-retries 0 -T4 $VMIP >/dev/null 2>&1; true"
check "Arx bloqueó el origen" waitfor 90 vm "arx undo 2>/dev/null | grep -q '$RXIP'"
UNDO=$(waitfor 60 python3 -c "
import json,sys,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
sys.exit(0 if any('Deshacer' in b['text'] or 'Undo' in b['text'] for m in sent for r in (m.get('reply_markup') or {}).get('inline_keyboard') or [] for b in r) else 1)" && python3 -c "
import json,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
for m in reversed(sent):
    for row in (m.get('reply_markup') or {}).get('inline_keyboard') or []:
        for b in row:
            if 'Deshacer' in b['text'] or 'Undo' in b['text']:
                print(b['callback_data']); raise SystemExit
")
check "botón «Deshacer» presente" test -n "$UNDO"
curl -fsS -X POST -d "{\"chat\": $CHAT, \"data\": \"$UNDO\"}" "$TG/press" >/dev/null
check "«Deshacer» pide el código" waitfor 20 python3 -c "
import json,sys,urllib.request
sent=json.load(urllib.request.urlopen('$TG/sent'))
sys.exit(0 if any(('6-digit' in m.get('text','') or '6 dígitos' in m.get('text','')) for m in sent if m['method']=='sendMessage') else 1)"
check "sin el código sigue bloqueado" vm "arx undo 2>/dev/null | grep -q '$RXIP'"
curl -fsS -X POST -d "{\"chat\": $CHAT, \"text\": \"$(code)\"}" "$TG/say" >/dev/null
# testigo: arx undo contesta (sale bien) y en lo que lista ya no está la IP
check "con el código: desbloqueado" waitfor 30 vm "o=\$(arx undo 2>/dev/null) && ! grep -q '$RXIP' <<<\"\$o\""
check "lo del escaneo llega a rsyslog TCP después (la cola no perdió nada)" waitfor 120 rx "grep -q '|port_scan|' /var/log/arxlab/tcp.log"
check "arx doctor: ningún destino en fallo al final" waitfor 120 vm "arx doctor 2>/dev/null | grep -E '^ *. *export' | grep -vq 'falla\|failing'"

echo
echo "export-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
