#!/bin/bash
# Dentro de la VM, como root: Arx de la versión anterior (su paquete), en guardia y con cuentas; config.json pasado a
# mano a UTF-16 con una clave repetida y accounts.json con la marca BOM y una clave repetida (y su copia .bak con otra);
# después, el paquete nuevo. Con DOWN (el paquete publicado de una versión anterior): bajar a ella con el permiso de la
# cuenta, cambiar allí la configuración y la clave, y volver; el gate nuevo toma lo de esa versión sin avisos ni bloqueo.
# Una orden cuyo anuncio no llega porque el gate se reinicia lo repite ella misma. Al final, con la autoprotección
# puesta: apagada a mano con el gate parado, el gate arranca con ella puesta y lo avisa; con su estado borrado con el
# gate parado (también con una marca de «primera vez» puesta a mano), lo avisa en crítico y no toma lo que afloja; y un
# permiso de bajar consultado sin bajar no hace que el arranque siguiente tome el disco. Lo llama
# lab/migrate-upgrade-lab.sh.
#   upgrade.sh deb|rpm OLD NEW [DOWN]
set -u
KIND=$1; OLD=$2; NEW=$3; DOWN=${4:-}
ACCT=labadmin
LABLANG=en   # el idioma del servidor (setup); protect-loop-es lo pone en español
KEY="una clave larga del laboratorio"
NEWKEY="otra clave larga del laboratorio, la de la otra versión"
CURKEY=$KEY
PASS=0; FAIL=0
ok() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
bad() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
PY=$(command -v python3.14 || command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3)

remove_arx() {
    systemctl disable --now arx arx-gate arx-firewall >/dev/null 2>&1
    pkill -9 -f "[a]rx.pyz" 2>/dev/null
    rm -rf /etc/arx /var/lib/arx /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
        /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/arx*.service.d /run/arx
    # con la autoprotección puesta y sin códigos que abran la ventana (un estado que no se puede creer), los scripts del
    # paquete no paran a Arx: el lab lo quita sin ellos (lo demás de este arranque se va al reiniciar la VM)
    if [ "$KIND" = deb ]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1 || {
            rm -f /var/lib/dpkg/info/arx.prerm /var/lib/dpkg/info/arx.postrm
            dpkg --purge --force-all arx >/dev/null 2>&1; }
    else
        dnf -y -q remove arx >/dev/null 2>&1 || rpm -e --noscripts --nodeps arx >/dev/null 2>&1
    fi
    rm -rf /usr/lib/arx; nft delete table inet arx 2>/dev/null; systemctl daemon-reload
}
install_pkg() {
    if [ "$KIND" = deb ]; then DEBIAN_FRONTEND=noninteractive dpkg -i "$1"; else dnf -y install "$1"; fi
}
strict() {   # el cargador de la versión instalada lee el fichero
    "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); from arx import config; config.read_strict('$1')"
}
lenient() {  # como leía la versión anterior
    "$PY" -c "import json, sys; print(json.dumps(json.loads(open('$1', 'rb').read()), sort_keys=True))"
}

# un código nuevo de la cuenta (uno por ventana de 30 s), con el secreto del fichero de alta de `arx setup`
fresh() {
    local w; w=$(( $(date +%s) / 30 ))
    if [ "$w" = "$(cat /root/lab-win 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
    echo "$w" > /root/lab-win
    "$PY" -c "import base64, time, hmac, hashlib, struct, re
s = re.search('secret=([A-Z2-7]+)', open('/etc/arx/enroll-$ACCT.txt').read()).group(1)
h = hmac.new(base64.b32decode(s), struct.pack('>Q', int(time.time() // 30)), hashlib.sha1).digest(); o = h[-1] & 15
print(str((struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6))"
}
acct() {   # acct CLAVE orden…: la orden con la cuenta (su clave y un código nuevo)
    local k=$1 c; shift; c=$(fresh)
    printf '%s\n%s\n' "$k" "$c" | ARX_LANG=en ARX_ACCOUNT="$ACCT" arx "$@" 2>&1
}
unlock_with() {   # la ventana con esa clave («Open for») y cerrarla en seguida
    local r; r=$(acct "$1" protect unlock); arx protect lock >/dev/null 2>&1
    grep -q 'Open for' <<<"$r" && return 0
    sed 's/^/    · /' <<<"$r" | tail -6 >&2; return 1
}
gate_q() {   # gate_q EXPRESIÓN: con la respuesta del gate a «status» en r
    "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
r = selfprotect.ask_gate({'op': 'status'}, timeout=10) or {}
sys.exit(0 if ($1) else 1)"
}
attest_same() {
    "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
r = selfprotect.ask_gate({'op': 'attest', 'file': 'config'}, timeout=10) or {}
sys.exit(0 if r.get('same') is $1 else 1)"
}
gate_state() { gate_q "(r.get('auth') or {}).get('state') == '$1'"; }   # cómo encontró su estado al arrancar
state_now() { gate_q "print((r.get('auth') or {}).get('state'))" 2>/dev/null; }
said_tail() { sed 's/^/    · /' <<<"$1" | tail -"${2:-4}"; }
# con la autoprotección puesta, systemctl stop|restart del gate solo con la ventana de una cuenta (arx protect unlock)
window_open() {
    local r; r=$(acct "$CURKEY" protect unlock --minutes "${1:-5}")
    grep -q 'Open for' <<<"$r" && return 0
    said_tail "$r" >&2; return 1
}
window_close() { arx protect lock >/dev/null 2>&1 || true; }
stopped_alerts() { grep -c "changed while Arx's gate was not running" /var/lib/arx/incidents.jsonl 2>/dev/null || true; }
waitfor() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

same_keys() {   # same_keys FICHERO ANTES CLAVE…: esas claves valen lo mismo
    local f=$1 before=$2; shift 2
    "$PY" -c "import json, sys
now = json.loads(open('$f', 'rb').read()); old = json.loads(open('$before').read())
bad = [k for k in sys.argv[1:] if now.get(k) != old.get(k)]
print('    distinto:', bad) if bad else None
sys.exit(1 if bad else 0)" "$@"
}
same_accounts() {
    "$PY" -c "import json, sys
now = json.loads(open('$1', 'rb').read())['accounts']; old = json.loads(open('$2').read())['accounts']
sys.exit(0 if {n: a.get('role') for n, a in now.items()} == {n: a.get('role') for n, a in old.items()} else 1)"
}

swtpm_restart() {   # otro arranque del TPM simulado; con «new», un TPM nuevo (que Arx nunca usó)
    pkill -f "swtpm chardev" 2>/dev/null; sleep 1
    [ "${1:-}" = new ] && rm -rf /var/lib/arxlab-swtpm && mkdir -p /var/lib/arxlab-swtpm
    swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/var/lib/arxlab-swtpm --daemon >/dev/null 2>&1
    waitfor 10 test -e /dev/tpmrm0
}
SWTPM=0; [ -e /dev/tpmrm0 ] && pgrep -f "swtpm chardev" >/dev/null && SWTPM=1
fresh_install() {   # el paquete nuevo, de cero: setup con el superadmin y el servicio
    install_pkg "$NEW" >/tmp/arxlab-mig-fresh.log 2>&1
    ( umask 077; printf '{"lang": "%s", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
        "$LABLANG" "$ACCT" "$KEY" > /root/answers.json )
    arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json /root/lab-win
    arx service install >/dev/null 2>&1
    CURKEY=$KEY
}
purge_with_permit() {
    local r; r=$(acct "$CURKEY" authorize-upgrade --remove)
    grep -q "allowed removing Arx" <<<"$r" || { sed 's/^/    · /' <<<"$r" | tail -3 >&2; return 1; }
    if [ "$KIND" = deb ]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/tmp/arxlab-mig-purge.log 2>&1
        ! dpkg -l arx 2>/dev/null | grep -q '^[ir]'
    else
        dnf -y -q remove arx >/tmp/arxlab-mig-purge.log 2>&1; rm -rf /etc/arx /var/lib/arx
        ! rpm -q arx >/dev/null 2>&1
    fi
}
earlier_alert() {   # el aviso crítico de una instalación anterior, sin el del estado desaparecido
    grep -q "there was an earlier installation of Arx on this server" /var/lib/arx/incidents.jsonl 2>/dev/null \
        && ! grep -q "state disappeared" /var/lib/arx/incidents.jsonl
}
gone_said() { grep -q "the gate's state disappeared while the gate was not running" /var/lib/arx/incidents.jsonl 2>/dev/null; }
pinned() { gate_q "r.get('loaded') and r.get('secrets_pinned')"; }
# la autoprotección, apagada en el gate: por su código (el texto va en el idioma del servidor); un gate de antes sin él,
# por su texto en cualquiera de los dos idiomas
OFF="(r.get('why_code') == 'off' if 'why_code' in r else str(r.get('why') or '').startswith(('off (arx protect on)', 'apagada (arx protect on)')))"

PHASE=${5:-main}   # main: hasta la purga · rest: lo demás, en un arranque nuevo · after-boot: el último arranque
if [ "${PHASE%-es}" = fresh-unlock ] || [ "${PHASE#perm-}" != "$PHASE" ]; then
    # …-es: con el servidor en español (setup con "lang": "es": el gate, el guardián y la CLI); …-sin: sin guardián
    # (arx service install no se hace: alguien que pone gate on y protect on antes de instalar el servicio)
    NOGUARD=0
    while :; do
        case $PHASE in
            *-es) LABLANG=es; PHASE=${PHASE%-es} ;;
            *-sin) NOGUARD=1; PHASE=${PHASE%-sin} ;;
            *) break ;;
        esac
    done
    # una instalación de cero en este arranque y la ventana de la cuenta al poco de poner la protección:
    #   fresh-unlock: setup --answers, learn, learn --seal, service install y protect on; la ventana a los 5 s, 30 s,
    #                 2 min y 5 min
    #   perm-X-Y-Z:   tras el paquete y service install, en ese orden: g (arx gate on), a (setup --answers: la cuenta),
    #                 p (arx protect on); la protección puesta de verdad en el núcleo y la ventana a los 30 s
    # de cero de verdad: sin el paquete ni nada de la fase anterior (unidades, sus .d, el estado)
    remove_arx
    if [ "$KIND" = deb ]; then dpkg --purge arx >/dev/null 2>&1; else rpm -e --noscripts arx >/dev/null 2>&1; fi
    rm -rf /etc/arx /var/lib/arx /etc/systemd/system/arx*.service.d; systemctl daemon-reload
    install_pkg "$NEW" >/tmp/arxlab-mig-fresh.log 2>&1
    answers() { ( umask 077; printf '{"lang": "%s", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
        "$LABLANG" "$ACCT" "$KEY" > /root/answers.json ); arx setup --answers /root/answers.json >/tmp/arxlab-mig-setup.log 2>&1
        rm -f /root/answers.json /root/lab-win; CURKEY=$KEY; }
    protect_on() { arx protect on >/tmp/arxlab-mig-pon.log 2>&1; PON=$?; T0=$(date +%s); sed 's/^/    | /' /tmp/arxlab-mig-pon.log | tail -2; }
    try_window() {   # try_window ETIQUETA: la ventana con la cuenta, y cerrarla
        local r; r=$(acct "$CURKEY" protect unlock --minutes 30); arx protect lock >/dev/null 2>&1
        if grep -q 'Open for' <<<"$r"; then ok "$1 (a los $(( $(date +%s) - T0 )) s)"; return 0; fi
        bad "$1 (a los $(( $(date +%s) - T0 )) s)"; said_tail "$r"
        echo "    gate: $(gate_q "print({k: r.get(k) for k in ('accounts', 'totp_wait', 'totp_wait_why', 'secrets', 'loaded', 'why')})" 2>/dev/null)"
        journalctl -u arx-gate --since "@$T0" --no-pager 2>/dev/null | grep -E "▸|⚠" | grep -viE "kernel cover|sensitive files|brake ready" \
            | tail -4 | sed 's/^.*python3[^:]*: /      /'
        return 1
    }
    if [ "$PHASE" = fresh-unlock ]; then
        echo "▸ instalación de cero, protect on y la ventana al poco"
        answers
        arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1
        arx service install >/dev/null 2>&1
        check "arx-gate activo" waitfor 60 systemctl is-active --quiet arx-gate
        protect_on
        check "protect on dice que la puso" test "$PON" = 0
        for d in 5 30 120 300; do
            left=$(( T0 + d - $(date +%s) )); [ "$left" -gt 0 ] && sleep "$left"
            try_window "la ventana con la cuenta, ${d} s después de protect on"
        done
    else
        order=${PHASE#perm-}
        echo "▸ instalación de cero en el orden $order, $LABLANG$([ "$NOGUARD" = 1 ] && echo ", sin guardián") (g: gate on · a: la cuenta · s: service install --enforce · p: protect on)"
        T0=$(date +%s)
        for step in ${order//-/ }; do
            TS=$(( $(date +%s) - 60 ))
            case $step in
                g) arx gate on >/tmp/arxlab-mig-gon.log 2>&1; sed 's/^/    | /' /tmp/arxlab-mig-gon.log | tail -1 ;;
                a) answers   # como en la realidad: tras setup, el servicio (salvo con s en el orden, o sin guardián)
                   case $order in *s*) ;; *) [ "$NOGUARD" = 1 ] || arx service install >/dev/null 2>&1 ;; esac ;;
                s) arx service install --enforce >/tmp/arxlab-mig-svc.log 2>&1; sed 's/^/    | /' /tmp/arxlab-mig-svc.log | tail -1 ;;
                p) protect_on ;;
            esac
            sleep 3
            # lo que hizo esa orden con systemd (desde un minuto antes): quién se paró, arrancó o se reinició
            echo "    · $step, systemd:"
            journalctl -u arx-gate -u arx --since "@$TS" --no-pager -o short-monotonic 2>/dev/null \
                | grep -E "systemd\[1\]: (Start|Stopp|Stopped|Started|arx[-a-z]*\.service: (Main process|Failed|Scheduled|Killing|Consumed|State))" \
                | sed 's/^/        /' | tail -12
        done
        echo "    · al final: $(gate_q "print({k: r.get(k) for k in ('accounts', 'totp_wait', 'secrets', 'loaded', 'why')})" 2>/dev/null)"
        echo "    · configuración en vigor: $(gate_q "print(r.get('config_ok'), r.get('why'))" 2>/dev/null) · disco: $(python3 -c "import json; d=json.load(open('/etc/arx/config.json')); print((d.get('gate') or {}).get('mode'), (d.get('protect') or {}).get('enabled'))" 2>/dev/null)"
        check "arx-gate activo" waitfor 60 systemctl is-active --quiet arx-gate
        check "protect on la dio por puesta" test "${PON:-1}" = 0
        [ "${PON:-1}" = 0 ] || sed 's/^/      | /' /tmp/arxlab-mig-pon.log | tail -4
        check "puesta de verdad: el gate la tiene en el núcleo" waitfor 30 gate_q "r.get('loaded') and not $OFF"
        arx protect status 2>&1 | head -4 | sed 's/^/    | /'
        systemctl stop arx-gate >/tmp/arxlab-mig-stop.log 2>&1; STOP=$?
        check "systemctl stop arx-gate, negado" bash -c "[ $STOP != 0 ] && systemctl is-active --quiet arx-gate"
        CRIT=$(python3 -c "
import json
for line in open('/var/lib/arx/incidents.jsonl'):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get('sev') == 'crit':
        print(e.get('kind'), '·', str(e.get('detail'))[:160])" 2>/dev/null); READ=$?
        # testigo: el registro se leyó y tiene entradas (la lista sale de él; vacía, solo si ninguna es crítica)
        check "ningún crítico" bash -c '[ "$1" = 0 ] && [ -s /var/lib/arx/incidents.jsonl ] && [ -z "$2" ]' _ "$READ" "$CRIT"
        [ -n "$CRIT" ] && sed 's/^/      · /' <<<"$CRIT"
        if [ "$NOGUARD" = 1 ]; then
            # sin guardián nadie pasa al gate los secretos de los códigos: protect on y protect status lo dicen
            check "sin guardián, protect on lo dice (arx service install)" grep -q "service install" /tmp/arxlab-mig-pon.log
            check "y arx protect status también" bash -c "arx protect status 2>&1 | grep -q 'service install'"
        else
            left=$(( T0 + 30 - $(date +%s) )); [ "$left" -gt 0 ] && sleep "$left"
            try_window "la ventana con la cuenta tras $order"
        fi
    fi
    remove_arx
    echo "migrate-upgrade ($KIND, $PHASE, $LABLANG): $PASS bien, $FAIL mal"
    [ "$FAIL" = 0 ]
    exit
fi
if [ "${PHASE#protect-loop}" != "$PHASE" ]; then
    # protect-loop-es: lo mismo con el servidor en español (el gate, el guardián y la CLI)
    [ "$PHASE" = protect-loop-es ] && LABLANG=es
    # arx protect off con la cuenta y arx protect on, ARX_MIG_LOOPS veces (10), con la CPU ocupada: cada vez el guardián y
    # el gate se reinician con el conjunto recién puesto; el gate nuevo lo recibe, los códigos valen, systemd no se
    # queda esperando a un gate que ya se va y el guardián no dice que no pudo pasarle los secretos
    N=${ARX_MIG_LOOPS:-10}
    echo "▸ la autoprotección apagada y puesta otra vez, $N veces, con la CPU ocupada"
    rm -rf /etc/arx /var/lib/arx
    fresh_install
    check "arx-gate activo" waitfor 60 systemctl is-active --quiet arx-gate
    check "el gate tiene las cuentas" waitfor 30 gate_q "r.get('accounts')"
    BUSY=""
    for _ in $(seq "$(nproc)"); do ( while :; do :; done ) & BUSY="$BUSY $!"; done
    # shellcheck disable=SC2064
    trap "kill $BUSY 2>/dev/null" EXIT
    for i in $(seq "$N"); do
        T0=$(date '+%Y-%m-%d %H:%M:%S')
        R=$(acct "$CURKEY" protect off)
        if ! grep -q "Self-protection off" <<<"$R"; then said_tail "$R"; bad "vuelta $i: apagarla con la cuenta"; continue; fi
        check "vuelta $i ($LABLANG): arx protect on lo da por puesto tras preguntárselo al gate" \
            bash -c 'arx protect on >/tmp/arxlab-mig-pon.log 2>&1 || { tail -3 /tmp/arxlab-mig-pon.log >&2; exit 1; }'
        check "vuelta $i: el gate nuevo con su conjunto" waitfor 90 pinned
        check "vuelta $i: los códigos valen (la ventana, con la cuenta)" unlock_with "$CURKEY"
        sleep 2
        J=$(journalctl -u arx-gate -u arx --since "$T0" --no-pager 2>/dev/null)
        # testigo: el journal de las dos unidades desde T0 se leyó y trae algo
        check "vuelta $i: systemd no se queda esperando a un gate que se va" \
            bash -c '[ -n "$1" ] && ! grep -qE "stop-sigterm. timed out|Failed to kill main process" <<<"$1"' _ "$J"
        # testigo: el mismo journal, no vacío
        check "vuelta $i: el guardián pasa los secretos al gate nuevo" \
            bash -c '[ -n "$1" ] && ! grep -qE "could not hand them over|no pudo pasárselos" <<<"$1"' _ "$J"
        grep -hE "gate: stopped in|its last writes took too long|stopping took too long" <<<"$J" \
            | sed 's/^.*python3[^:]*: /      /' | head -3
    done
    # shellcheck disable=SC2086
    kill $BUSY 2>/dev/null
    remove_arx
    echo "migrate-upgrade ($KIND, protect on ×$N, $LABLANG): $PASS bien, $FAIL mal"
    [ "$FAIL" = 0 ]
    exit
fi
if [ "$PHASE" = after-boot ]; then
    # otro arranque de la máquina: bpffs vacío; el TPM simulado, el mismo (con su contador)
    echo "▸ otro arranque de la máquina: una instalación de cero"
    rm -rf /etc/arx /var/lib/arx
    fresh_install
    check "arx-gate activo" waitfor 60 systemctl is-active --quiet arx-gate
    check "el gate tiene las cuentas" waitfor 30 gate_q "r.get('accounts')"
    if [ "$SWTPM" = 1 ]; then
        check "con TPM: el contador dice que hubo una instalación anterior: «previous»" waitfor 30 gate_state previous
        check "aviso crítico de la instalación anterior" waitfor 90 earlier_alert
        check "y sin aflojar nada: la autoprotección que hace cumplir, puesta" \
            gate_q "not $OFF"
        GONE=forged
    else
        check "sin TPM: una primera vez" waitfor 30 gate_state empty
        GONE=gone
    fi
    # con TPM, «previous» ya la pone (lo más estricto); sin él, la pone la cuenta
    if waitfor 30 pinned || { arx protect on >/dev/null 2>&1; waitfor 60 pinned; }; then
        # con el conjunto fijado de este arranque y sin traspaso, la instalación siguiente no es una primera vez
        echo "▸ quitado sin permiso (el gate parado a mano y el paquete a la fuerza) y vuelto a instalar: «$GONE»"
        remove_arx
        fresh_install
        check "arx-gate activo de nuevo" waitfor 60 systemctl is-active --quiet arx-gate
        check "su estado: «$GONE»" waitfor 30 gate_state "$GONE"
        check "aviso crítico del estado desaparecido" waitfor 90 gone_said
        check "y sin aflojar nada: la autoprotección que hace cumplir, puesta" \
            gate_q "not $OFF"
    else
        echo "  (sin conjunto fijado: $(gate_q "print(r.get('secrets'), r.get('loaded'), r.get('why'))" 2>/dev/null); no se prueba)"
    fi
    remove_arx
    echo "migrate-upgrade ($KIND, otro arranque): $PASS bien, $FAIL mal"
    [ "$FAIL" = 0 ]
    exit
fi

if [ "$PHASE" = main ]; then
remove_arx
[ "$SWTPM" = 1 ] && { swtpm_restart new || { bad "sin TPM simulado"; exit 1; }; }
echo "▸ la versión anterior"
install_pkg "$OLD" >/tmp/arxlab-mig-old.log 2>&1 || { bad "no se instaló $OLD"; tail -5 /tmp/arxlab-mig-old.log; exit 1; }
( umask 077; printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
    "$ACCT" "$KEY" > /root/answers.json )
arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json
arx service install >/dev/null 2>&1
sleep 8
echo "  antes: $(arx --version 2>/dev/null | head -1) · arx $(systemctl is-active arx) · arx-gate $(systemctl is-active arx-gate)"
check "la versión anterior gobierna con cuentas" grep -q '"accounts_since"' /etc/arx/config.json
[ -f /etc/arx/config.json.bak ] || cp /etc/arx/config.json /etc/arx/config.json.bak

echo "▸ lo editado a mano que la versión anterior leía"
"$PY" - <<'PYEDIT'
import json
def dup(text_obj):
    k = next(iter(text_obj))
    return json.dumps(text_obj)[:-1] + ", " + json.dumps(k) + ": " + json.dumps(text_obj[k]) + "}"
p = "/etc/arx/config.json"
d = json.load(open(p, "rb"))
open(p, "wb").write(dup(d).encode("utf-16"))                       # UTF-16, con una clave repetida
p = "/etc/arx/config.json.bak"
d = json.load(open(p, "rb"))
open(p, "wb").write(dup(d).encode())                               # la copia, con una clave repetida
p = "/etc/arx/accounts.json"
d = json.loads(open(p, "rb").read())
open(p, "wb").write(b"\xef\xbb\xbf" + dup(d).encode())             # BOM y una clave repetida
PYEDIT
lenient /etc/arx/config.json > /root/cfg.before
lenient /etc/arx/accounts.json > /root/acc.before
check "config.json es UTF-16 y la versión anterior lo lee" test -s /root/cfg.before
check "accounts.json lleva BOM y la versión anterior lo lee" test -s /root/acc.before

echo "▸ el paquete nuevo"
install_pkg "$NEW" >/tmp/arxlab-mig-new.log 2>&1
RC=$?
sed 's/^/    | /' /tmp/arxlab-mig-new.log | grep -iE "arx:|rewritten|reescrito|error|fail" | head -20
check "el paquete nuevo se instala" test "$RC" = 0
check "la actualización dice que pasó config.json" grep -q "config.json was rewritten" /tmp/arxlab-mig-new.log
check "la actualización dice que pasó accounts.json" grep -q "accounts.json was rewritten" /tmp/arxlab-mig-new.log
check "la actualización dice que pasó config.json.bak" grep -q "config.json.bak was rewritten" /tmp/arxlab-mig-new.log
check "config.json lo lee el cargador estricto" strict /etc/arx/config.json
check "accounts.json lo lee el cargador estricto" strict /etc/arx/accounts.json
check "config.json.bak lo lee el cargador estricto" strict /etc/arx/config.json.bak
check "config.json dice lo mismo que antes (lo que decide)" same_keys /etc/arx/config.json /root/cfg.before \
    protect accounts_since lang accounts
check "accounts.json dice lo mismo que antes (cuentas y papeles)" same_accounts /etc/arx/accounts.json /root/acc.before
check "los originales, guardados aparte" bash -c "[ \$(ls /etc/arx/*.pre-0.1.2-* 2>/dev/null | wc -l) -ge 3 ]"
# testigo: /etc/arx está y tiene los originales apartados (la comprobación de arriba)
check "nada se apartó como dañado" bash -c "test -d /etc/arx && ! ls /etc/arx/*.corrupt-* >/dev/null 2>&1"
check "la marca de esta versión" grep -q . /var/lib/arx/.state-migrated
sleep 10
check "arx activo" systemctl is-active --quiet arx
check "arx-gate activo" systemctl is-active --quiet arx-gate
check "el gate tiene las cuentas" "$PY" -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
r = selfprotect.ask_gate({'op': 'status'}, timeout=10) or {}
sys.exit(0 if r.get('accounts') else 1)"
check "arx status responde" arx status
echo "  después: $(arx --version 2>/dev/null | head -1)"

if [ -n "$DOWN" ]; then
    echo "▸ bajar con permiso a $(basename "$DOWN"), cambiar allí y volver"
    R=$(acct "$KEY" authorize-upgrade --to "$(basename "$DOWN" | sed 's/^arx_//; s/_all.deb$//')")
    sed 's/^/    | /' <<<"$R" | tail -3
    check "el permiso de bajar, con la cuenta" grep -q "allowed going back to Arx" <<<"$R"
    install_pkg "$DOWN" >/tmp/arxlab-mig-down.log 2>&1
    check "la versión anterior se instala con el permiso" bash -c "dpkg -l arx 2>/dev/null | grep -q '^ii  arx  *$(basename "$DOWN" | sed 's/^arx_//; s/_all.deb$//')'"
    check "su guardián en marcha" waitfor 60 systemctl is-active --quiet arx
    sleep 5
    R=$(acct "$KEY" config set autonomy.mode assisted)
    check "allí, la configuración cambiada con la cuenta" grep -q '"assisted"' /etc/arx/config.json
    c=$(fresh)
    R=$(printf '%s\n%s\n%s\n%s\n' "$KEY" "$c" "$NEWKEY" "$NEWKEY" | ARX_LANG=en ARX_ACCOUNT="$ACCT" arx account passwd 2>&1)
    check "allí, la clave de la cuenta cambiada" grep -q "✓" <<<"$R" && CURKEY=$NEWKEY
    BEFORE_UP=$(stopped_alerts)
    install_pkg "$NEW" >/tmp/arxlab-mig-up.log 2>&1
    check "de vuelta al paquete nuevo" test "$?" = 0
    check "arx-gate activo de vuelta" waitfor 60 systemctl is-active --quiet arx-gate
    check "el gate tiene las cuentas de vuelta" waitfor 30 gate_q "r.get('accounts')"
    # el mismo programa que antes de bajar: se compara con lo sellado (lo cambiado en la otra versión, en crítico
    # y sin tomarlo); la cuenta lo adopta
    CURKEY=$KEY
    check "el gate no avala la configuración de la otra versión" waitfor 30 attest_same False
    check "la clave de antes sigue valiendo" unlock_with "$KEY"
    more_stopped() { [ "$(stopped_alerts)" -gt "$BEFORE_UP" ]; }
    check "aviso crítico de «cambiado con el gate parado»" waitfor 60 more_stopped
    c=$(fresh)
    printf '%s\n%s\ny\n' "$KEY" "$c" | ARX_LANG=en ARX_ACCOUNT="$ACCT" arx protect adopt >/tmp/arxlab-mig-adopt.log 2>&1
    check "la cuenta lo adopta y el gate lo avala" waitfor 30 attest_same True
    unlock_with "$NEWKEY" 2>/dev/null && CURKEY=$NEWKEY
    check "y entra con la clave que tiene ahora la cuenta" unlock_with "$CURKEY"
fi

echo "▸ una orden cuyo anuncio no llega porque el gate se reinicia: lo repite ella misma (Y5)"
BEFORE_Y5=$(stopped_alerts)
c=$(fresh)
ARX_LANG=en "$PY" - "$ACCT" "$CURKEY" "$c" >/tmp/arxlab-y5.log 2>&1 <<'PYY5'
import os, subprocess, sys, time
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx import accounts, config
name, key, code = sys.argv[1:4]
who = accounts.authorize("configure", "config set autonomy.decide_after_s", ask=lambda p: code,
                         ask_secret=lambda p: key, name=name)
assert who == name, who
real = accounts.announce


def announce(*a, **k):   # entre escribir y anunciarlo, el gate se reinicia
    subprocess.run(["systemctl", "stop", "arx-gate"], check=False)
    subprocess.Popen(["bash", "-c", "sleep 4; systemctl start arx-gate"])
    return real(*a, **k)


accounts.announce = announce
cfg = config.load_config_disk() or {}
cfg.setdefault("autonomy", {})["decide_after_s"] = 77
config.save_config(cfg)
print("guardado")
PYY5
sed 's/^/    | /' /tmp/arxlab-y5.log | tail -4
check "la orden escribió con su pase" grep -q "guardado" /tmp/arxlab-y5.log
check "esperó al gate para repetir su anuncio" grep -q "waiting for it to take this change" /tmp/arxlab-y5.log
check "arx-gate vuelve" waitfor 30 systemctl is-active --quiet arx-gate
check "el gate nuevo lo tomó de esa orden (avala el disco)" waitfor 30 attest_same True
# testigo: el estado está (y el gate acaba de avalar lo escrito: la comprobación de arriba)
check "sin fichero intermedio" bash -c "test -d /var/lib/arx && test ! -e /var/lib/arx/announce-pending.json"
sleep 100
check "sin aviso de «cambiado con el gate parado»" test "$(stopped_alerts)" = "$BEFORE_Y5"

echo "▸ quitar Arx con permiso (purga) y volver a instalarlo"
# con el conjunto fijado (el LSM bpf), el traspaso decide: una primera vez. Sin él (un gate que aún espera el suyo tras
# la actualización), lo que quede de este arranque en bpffs y, con TPM, el contador
arx protect on >/dev/null 2>&1       # el conjunto fijado es de la autoprotección
PINNED=0; waitfor 60 pinned && PINNED=1
echo "    el conjunto del gate: $(gate_q "print(r.get('secrets'))" 2>/dev/null) · bpffs: $(ls /sys/fs/bpf 2>/dev/null | tr '\n' ' ')"
R=$(acct "$CURKEY" authorize-upgrade --remove)
grep -q "allowed removing Arx" <<<"$R" || { said_tail "$R"; echo "    estado del gate: $(state_now)"; }
check "el permiso de quitar, con la cuenta" grep -q "allowed removing Arx" <<<"$R"
if [ "$KIND" = deb ]; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/tmp/arxlab-mig-purge.log 2>&1
    # testigo: dpkg contesta por el paquete y dice que no está (un o pn), o que no lo conoce
    check "Arx quitado y purgado" bash -c "dpkg-query -W -f='\${db:Status-Abbrev}' arx 2>&1 | grep -qE '^(un|pn)|no packages found'"
else
    dnf -y -q remove arx >/tmp/arxlab-mig-purge.log 2>&1; rm -rf /etc/arx /var/lib/arx
    # testigo: rpm contesta que no está
    check "Arx quitado" bash -c "rpm -q arx 2>&1 | grep -q 'is not installed'"
fi
# testigo: el paquete ya no está (las dos de arriba); y /var/lib y /etc se ven
check "sin su estado ni su configuración" bash -c "test -d /var/lib && test -d /etc && test ! -e /var/lib/arx/gate-auth.json && test ! -e /etc/arx/config.json"
install_pkg "$NEW" >/tmp/arxlab-mig-reinstall.log 2>&1
( umask 077; printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' \
    "$ACCT" "$KEY" > /root/answers.json )
arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json /root/lab-win
arx service install >/dev/null 2>&1
CURKEY=$KEY
check "arx-gate activo de nuevo" waitfor 60 systemctl is-active --quiet arx-gate
check "el gate tiene las cuentas nuevas" waitfor 30 gate_q "r.get('accounts')"
echo "    al volver, bpffs: $(ls /sys/fs/bpf 2>/dev/null | tr '\n' ' ')"
not_first() { gate_q "(r.get('auth') or {}).get('state') in ('previous', 'forged', 'gone')"; }
first_said() { earlier_alert || gone_said; }
if [ "$PINNED" = 0 ] && { [ "$SWTPM" = 1 ] || ls -d /sys/fs/bpf/arx-sec-* >/dev/null 2>&1; }; then
    # sin traspaso (el gate no tenía su conjunto): con TPM, el contador; sin él, el conjunto que quede de este arranque.
    # No es una primera vez, y se dice en crítico
    check "sin traspaso: no es una primera vez («previous», «forged» o «gone»)" waitfor 30 not_first
    check "aviso crítico de la instalación anterior o del estado desaparecido" waitfor 90 first_said
    check "y sin aflojar nada: la autoprotección que hace cumplir, puesta" \
        gate_q "not $OFF"
else
    check "su estado: una primera vez (ni «forged» ni «gone» ni «previous»)" waitfor 30 gate_state empty
    sleep 20
    # testigo: el registro de incidentes está y se lee
    check "sin aviso crítico del estado del gate" \
        bash -c "test -r /var/lib/arx/incidents.jsonl && ! grep -qE 'gate-auth.json|state disappeared|earlier installation' /var/lib/arx/incidents.jsonl"
fi
remove_arx
echo "migrate-upgrade ($KIND, primer arranque): $PASS bien, $FAIL mal"
[ "$FAIL" = 0 ]
exit
fi

# rest: un arranque nuevo (sin conjuntos fijados de antes) y, con TPM, uno que Arx nunca usó
[ "$SWTPM" = 1 ] && { swtpm_restart new || { bad "sin TPM simulado"; exit 1; }; }
echo "▸ otro arranque: una instalación de cero"
rm -rf /etc/arx /var/lib/arx
fresh_install
check "arx-gate activo" waitfor 60 systemctl is-active --quiet arx-gate
check "el gate tiene las cuentas" waitfor 30 gate_q "r.get('accounts')"
check "su estado: una primera vez" waitfor 30 gate_state empty
arx protect on >/dev/null 2>&1
if waitfor 60 pinned; then
    echo "▸ quitar Arx con permiso y volver a instalarlo en el mismo arranque: una primera vez (el traspaso)"
    echo "    antes de quitarlo: $(gate_q "print(r.get('secrets'))" 2>/dev/null) · bpffs: $(ls /sys/fs/bpf | tr '\n' ' ')"
    check "el permiso de quitar, con la cuenta, y Arx quitado" purge_with_permit
    echo "    después: bpffs: $(ls /sys/fs/bpf | tr '\n' ' ')"
    journalctl -u arx-gate --since "-3min" --no-pager 2>/dev/null | grep -E "▸|⚠" | tail -6 | sed 's/^/      /'
    check "queda el conjunto con el traspaso" bash -c "ls -d /sys/fs/bpf/arx-sec-* >/dev/null 2>&1"
    fresh_install
    check "arx-gate activo de nuevo" waitfor 60 systemctl is-active --quiet arx-gate
    check "el gate tiene las cuentas nuevas" waitfor 30 gate_q "r.get('accounts')"
    check "su estado: una primera vez" waitfor 30 gate_state empty
    sleep 20
    # testigo: el registro de incidentes está y se lee
    check "sin aviso crítico del estado del gate" \
        bash -c "test -r /var/lib/arx/incidents.jsonl && ! grep -qE 'gate-auth.json|state disappeared|earlier installation' /var/lib/arx/incidents.jsonl"
else
    echo "  (sin el LSM bpf: sin conjunto fijado, el traspaso no se prueba)"
fi

echo "▸ la autoprotección puesta"
arx protect on >/dev/null 2>&1
check "el gate avala la configuración con la autoprotección puesta" waitfor 60 attest_same True
sleep 5
if gate_q "r.get('loaded')"; then KERNEL=1; else KERNEL=0; fi
check "el gate la tiene puesta" gate_q "r.get('loaded') or not $OFF"

echo "▸ escrito con el gate parado (la autoprotección apagada a mano)"
BEFORE_STOP=$(stopped_alerts)
window_open 5 || bad "la ventana, con la cuenta"
systemctl stop arx-gate
"$PY" - <<'PYSTOP'
import json
p = "/etc/arx/config.json"
d = json.load(open(p, "rb"))
d.setdefault("channels", {})["loosen"] = "code"       # afloja: pide cuenta
d.setdefault("protect", {})["enabled"] = False         # la autoprotección, apagada a mano
open(p, "w").write(json.dumps(d))
PYSTOP
systemctl start arx-gate
window_close
sleep 3
check "arx-gate vuelve a arrancar" systemctl is-active --quiet arx-gate
check "el gate no avala lo escrito con él parado" attest_same False
if [ "$KERNEL" = 1 ]; then
    check "el gate arranca con la autoprotección en el núcleo" waitfor 20 gate_q "r.get('loaded')"
else
    check "el gate arranca con la autoprotección puesta" waitfor 20 gate_q "not $OFF"
fi
seen=1
for _ in $(seq 60); do
    if [ "$(stopped_alerts)" -gt "$BEFORE_STOP" ]; then seen=0; break; fi
    sleep 3
done
check "aviso crítico de «cambiado con el gate parado»" test "$seen" = 0

echo "▸ el permiso de bajar consultado sin bajar, y un reinicio (Y3)"
R=$(acct "$CURKEY" authorize-upgrade --to 0.1.1.1)
grep -q "allowed going back to Arx" <<<"$R" || { said_tail "$R"; echo "    estado del gate: $(state_now)"; }
check "el permiso, con la cuenta" grep -q "allowed going back to Arx" <<<"$R"
arx authorize-upgrade --check upgrade --to 0.1.1.1 >/dev/null 2>&1   # lo que pregunta el gancho de dpkg; nadie baja
window_open 5 || bad "la ventana, con la cuenta"
systemctl restart arx-gate
window_close
check "arx-gate vuelve" waitfor 30 systemctl is-active --quiet arx-gate
check "el arranque no toma el disco: sigue sin avalar la autoprotección apagada" waitfor 20 attest_same False
check "y lo dice («el Arx instalado es el mismo»)" waitfor 120 \
    grep -q "the installed Arx is the same one" /var/lib/arx/incidents.jsonl

# con la autoprotección puesta, el gate solo se para con la ventana de una cuenta; con su estado borrado, después no hay
# códigos que la abran (lo que no se puede creer no se toma): el estado, su llave y la marca van en una sola parada
# con TPM (ARX_MIG_TPM=1: uno simulado con swtpm), un estado que falta en una máquina que ya selló es «forged»
GONE=gone; gate_q "(r.get('auth') or {}).get('tpm') or (r.get('auth') or {}).get('state') == 'forged'" && GONE=forged
echo "▸ el estado del gate y su llave borrados a mano con el gate parado, y una marca de «primera vez» puesta a mano (Y1)"
gone_alerts() { grep -c "the gate's state disappeared while the gate was not running" /var/lib/arx/incidents.jsonl \
    2>/dev/null || true; }
BEFORE_GONE=$(gone_alerts)
window_open 5 || bad "la ventana, con la cuenta"
systemctl stop arx-gate
rm -f /var/lib/arx/gate-auth.json /var/lib/arx/arx-gate-auth.tpmkey   # el estado y su llave, a mano
printf '0.1.2\n' > /var/lib/arx/.gate-first
systemctl start arx-gate
window_close
check "arx-gate vuelve a arrancar sin su estado" waitfor 30 systemctl is-active --quiet arx-gate
gone_more() { [ "$(gone_alerts)" -gt "$BEFORE_GONE" ]; }
check "aviso crítico de «el estado del gate desapareció»" waitfor 90 gone_more
check "la marca no decide nada: el estado es «$GONE»" waitfor 30 gate_state "$GONE"
check "sigue sin avalar la autoprotección apagada en el disco" attest_same False
if [ "$KERNEL" = 1 ]; then
    check "sigue con la autoprotección en el núcleo" waitfor 20 gate_q "r.get('loaded')"
else
    check "sigue con la autoprotección puesta" waitfor 20 gate_q "not $OFF"
fi
rm -f /var/lib/arx/.gate-first

remove_arx
echo "migrate-upgrade ($KIND): $PASS bien, $FAIL mal"
[ "$FAIL" = 0 ]
