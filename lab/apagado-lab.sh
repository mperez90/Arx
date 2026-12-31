#!/usr/bin/env bash
# 0.1.2 (apagado): el guardián se va rápido y limpio en cada apagado, con la autoprotección y sin ella.
#   bash lab/apagado-lab.sh                       # VM de Lima apgl-d13 (Debian 13); la crea si no existe
#   ARX_LAB_VM=otra ARX_LAB_REV=<commit> ARX_LAB_REBOOTS=20 ARX_LAB_STOPS=20 bash lab/apagado-lab.sh
# Lo que mide, con reinicios REALES de la VM (la mitad nada más quedar el sistema en marcha, con el primer barrido del
# guardián a medias; la otra mitad, más tarde):
#   · sin protección: cuánto tarda systemd en parar arx.service en cada apagado (de «Stopping» a «Stopped», en el diario
#     del arranque anterior) y en cada `systemctl stop`;
#   · con protección: lo mismo en cada apagado, sin un aviso de «alguien intentó parar Arx» por ninguno de ellos, y un
#     SIGTERM que no es un apagado (systemctl kill) sigue negado y anotado;
#   · con protección: una unidad con un nombre casi de apagado que choca con arx.service no lo para (lo anota), y un
#     reinicio de verdad cancelado al momento, o lo más tarde posible, deja al guardián, al vigía y al gate otra vez en
#     marcha, con su aviso;
#   · con protección: un apagado que no termina (sin y con replace-irreversibly): el guardián no se para o vuelve a los
#     SHUTDOWN_STUCK_S, con su aviso; si lo que contesta en el socket privado de systemd no es systemd (detrás de una
#     unidad .socket con Accept=no o Accept=yes, o con FDSTORE=1), Arx no toma sus respuestas: ni el guardián ni el
#     vigía se van, y queda el aviso; tras un soft-reboot, ningún aviso; tras un reinicio cancelado en el que el primer
#     arranque del guardián falla, vuelve y el aviso dice lo que volvió; un apagado de verdad de más de 5 min desmonta
#     /var/log y /var/lib/arx sin «busy» aunque Arx vigile mientras tanto; un reinicio cancelado después de alcanzar
#     shutdown.target, antes y después de desmontar /var/lib/arx: Arx vuelve, lo apartado se escribe en su montaje y
#     nada en el disco raíz; si el montaje no vuelve, el guardián arranca igual, nadie escribe en su lugar y lo dicen;
#     sin ningún apagado, /var/log/arx borrado o sustituido no deja a nadie en reposo (se vuelve a crear y se avisa);
#     un montaje con nofail que falla o una unidad de montaje rota no impiden que Arx arranque, y con /var/lib/arx
#     borrado y vuelto a crear el gate vuelve a escribir en él; otro sistema de ficheros montado sobre /var/log/arx (con
#     todo en marcha, y con el guardián que vuelve a arrancar con él encima) se avisa en crítico y nadie queda esperando;
#     con /var/lib/arx como montaje de red, el gate lo pide sin arrastrar network-online.target ni local-fs.target; con
#     el montaje fuera 16 min y el temporizador de rearranque instalado, ni el temporizador ni el guardián muerto con la
#     ventana abierta (arx-down.service) llevan al modo de emergencia, y el diario de sshd se sigue leyendo sin auth.log;
#     otro sistema de ficheros encima de /var/lib/arx o de /etc/arx (con un estado falso), o otro directorio del mismo
#     disco (un bind), con Arx en marcha, al volver a arrancar y montado y quitado deprisa, no se toma; un apagado
#     pedido y cancelado se dice en crítico una vez; con el disco en reposo, una cuarentena y una copia no escriben en /var/lib/arx; tras un
#     soft-reboot que deja /var/lib/arx en otra imagen, el gate arranca;
#   · de la consola de cada apagado: cuánto dura entero y que nada se cuelga ni se fuerza (desmontar, volver a solo
#     lectura, procesos que hay que matar, el diario). /var/log y /var/lib/arx van en sistemas de ficheros propios:
#     cada apagado los desmonta.
# Necesita una VM SIN Arx instalado (la crea si no existe): instala el .deb de esta rama.
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LAB_VM:-apgl-d13}
REV=${ARX_LAB_REV:-HEAD}
REBOOTS=${ARX_LAB_REBOOTS:-20}
STUCK_S=${ARX_LAB_STUCK_S:-300}           # = selfprotect.SHUTDOWN_STUCK_S
STOPS=${ARX_LAB_STOPS:-20}
STOP_MAX_S=${ARX_LAB_STOP_MAX_S:-10}     # lo más que puede tardar systemd en parar arx.service
SPAN_MAX_S=${ARX_LAB_SPAN_MAX_S:-20}     # lo más que puede tardar un apagado entero (de «powering down» al final)
SERIAL_DIR=${ARX_LAB_SERIAL_DIR:-$(mktemp -d)}   # la consola de cada apagado
FAILED=0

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
# testigo: la VM contesta y mountpoint sale con 32, su «no es un punto de montaje» (no con 1, un error)
not_mounted() { v true || return 1; v mountpoint -q "$1"; [ $? = 32 ]; }
# con plazo de reloj (si el Mac se duerme, no un bucle sin fin)
within() { local end=$((SECONDS + $1)); shift; while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 2; done; return 1; }
running() { vsh "systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'"; }
guard_pid() { v systemctl show -p MainPID --value arx; }
gate_pid() { v systemctl show -p MainPID --value arx-gate; }
# la cuenta del lab (superadmin): su clave y un código de su autenticador, uno por ventana de 30 s
ACCT=labadmin
KEY="una clave larga del laboratorio"
LASTWIN=$(mktemp)
vpy() { limactl shell "$VM" sudo python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); $1"; }
acode() {
  local w last; w=$(( $(date +%s) / 30 )); last=$(cat "$LASTWIN" 2>/dev/null); last=${last:-0}
  if [ "$w" -le "$last" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
  echo "$w" > "$LASTWIN"
  vpy "import base64, re
from arx import config, totp
s = (config.load_secrets().get('accounts_totp') or {}).get('$ACCT') or ''
e = config.config_dir() / 'enroll-$ACCT.txt'
if not s and e.exists():
    m = re.search(r'secret=([A-Z2-7]+)', e.read_text())
    s = m.group(1) if m else ''
print(totp._code(base64.b32decode(s), $w))"
}
acct() { local c; c=$(acode); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_ACCOUNT="$ACCT" arx "$@"; }
# la ventana para parar o reiniciar Arx (con la cuenta del lab); si la primera petición no la abre, otra a los 30 s
unlock() { local out; out=$(acct protect unlock --minutes "$1" 2>&1 | grep -m1 'Open for')
           [ -n "$out" ] || { sleep 30; out=$(acct protect unlock --minutes "$1" 2>&1 | grep -m1 'Open for'); }
           echo "$out"; }
# el gate tiene los secretos de los códigos (no espera a que se los devuelva el guardián)
secrets_back() { [ "$(vpy "from arx.modules import selfprotect
print((selfprotect.ask_gate({'op': 'status'}) or {}).get('totp_wait'))" 2>/dev/null | tail -1)" = False ]; }

# lo que tardó la ÚLTIMA parada de arx.service en el arranque anterior (la del apagado), según su diario: «s», o «no»
# si no llegó a pararse limpia
stop_time() {
  vsh "journalctl -b -1 -u arx.service -o short-monotonic --no-pager 2>/dev/null" | awk '
    match($0, /^\[ *[0-9]+\.[0-9]+\]/) { ts = substr($0, RSTART + 1, RLENGTH - 2) + 0 }
    /Stopping arx\.service/ { t0 = ts; t1 = 0; bad = 0 }
    t0 && /arx\.service: State .*timed out|arx\.service: Killing|arx\.service: Failed with result/ { bad = 1 }
    /Stopped arx\.service|arx\.service: Deactivated successfully/ && t0 && !t1 { t1 = ts }
    END { if (!t0 || !t1 || bad) print "no"; else printf "%.1f\n", t1 - t0 }'
}
# los «Arx se detuvo» críticos (no los de un apagado, que se anotan sin alarma) en el registro
stops_crit() { vsh "grep '\"self_stopped\"' /var/lib/arx/incidents.jsonl 2>/dev/null | grep -c '\"sev\": *\"crit\"' || true" | tail -1; }
# los avisos de «alguien intentó parar Arx» (SIGTERM negado) en el registro
refused_count() { vsh "grep -c 'someone tried to stop Arx without an Arx account\|alguien intentó parar Arx sin una cuenta' /var/lib/arx/incidents.jsonl 2>/dev/null || true" | tail -1; }

# de la consola de un apagado (su último «System is powering down» en adelante): cuánto duró hasta la última línea, y
# si hubo algo colgado o forzado (desmontar o volver a solo lectura que falla, procesos que hubo que matar, el diario)
console_part() { awk '/System is powering down/ { buf = "" } { buf = buf $0 "\n" } END { printf "%s", buf }' "$1"; }
console_span() { console_part "$1" | awk 'match($0, /^\[ *[0-9]+\.[0-9]+\]/) { ts = substr($0, RSTART + 1, RLENGTH - 2) + 0
    if (!t0) t0 = ts; t1 = ts } END { if (t0) printf "%.1f\n", t1 - t0; else print "no" }'; }
console_trouble() { console_part "$1" | grep -aiE "failed (to )?(unmount|remount)|could not (unmount|remount)|\
still around after SIGKILL|Sending SIGKILL to PID|Waiting for process: |journal.*(failed|error)|timed out\. Killing|\
State '[^']*' timed out|Job [^ ]+ timed out|operation timed out|target is busy" | head -3; }
TIMES=()
SPANS=()
TROUBLE=()
reboots() {   # $1: etiqueta
  local i s t early f sp tr
  TIMES=(); SPANS=(); TROUBLE=()
  for i in $(seq "$REBOOTS"); do
    within 180 running || true
    early=$((i % 2))
    [ "$early" -eq 0 ] && sleep $((20 + RANDOM % 25))
    s=$SECONDS; limactl stop "$VM" >/dev/null 2>&1; s=$((SECONDS - s))
    f="$SERIAL_DIR/$2-$i.log"; cp "$HOME/.lima/$VM/serialv.log" "$f" 2>/dev/null
    sp=$(console_span "$f"); tr=$(console_trouble "$f")
    SPANS+=("$sp"); [ -n "$tr" ] && TROUBLE+=("$i: $tr")
    limactl start "$VM" >/dev/null 2>&1 || { echo "la VM no volvió a arrancar"; exit 2; }
    within 180 running || true
    t=$(stop_time)
    TIMES+=("$t")
    echo "  $1 · apagado $i ($([ "$early" -eq 1 ] && echo 'nada más arrancar' || echo 'más tarde')): arx.service parado en ${t} s; el apagado entero, ${sp} s (la VM, ${s} s)"
  done
}
spans_ok() {
  local t
  for t in "${SPANS[@]}"; do
    [ "$t" = "no" ] && return 1
    awk -v t="$t" -v m="$SPAN_MAX_S" 'BEGIN { exit !(t <= m) }' || return 1
  done
}
span_summary() { printf '%s\n' "${SPANS[@]}" | awk '$1 != "no" { n++; s += $1; if ($1 > m) m = $1 }
  END { printf "  el apagado entero: media %.1f s · máximo %.1f s\n", n ? s / n : 0, m }'; }
no_trouble() { [ "${#TROUBLE[@]}" -eq 0 ] || { printf '    %s\n' "${TROUBLE[@]}"; return 1; }; }
all_fast() {
  local t
  for t in "${TIMES[@]}"; do
    [ "$t" = "no" ] && return 1
    awk -v t="$t" -v m="$STOP_MAX_S" 'BEGIN { exit !(t <= m) }' || return 1
  done
}
summary() { printf '%s\n' "${TIMES[@]}" | awk '$1 != "no" { n++; s += $1; if ($1 > m) m = $1 } $1 == "no" { k++ }
  END { printf "  %d apagados · media %.1f s · máximo %.1f s · sin pararse: %d\n", n + k, n ? s / n : 0, m, k }'; }

step "VM $VM"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  # sin containerd (Lima lo pone por omisión): su rootlesskit cambia de sesión de login y, con lo que hace el lab, Arx
  # lo toma por la cuenta del lab tomada y la cierra
  limactl create --name "$VM" --tty=false --cpus 2 --memory 2 --disk 12 \
    --set '.containerd.system=false | .containerd.user=false' template://debian-13 >/dev/null 2>&1 \
    || { echo "no se pudo crear la VM"; exit 2; }
fi
limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1
within 180 running || true
if v dpkg-query -W -f='${Status}' arx 2>/dev/null | grep -q installed; then
  echo "ABORTO: Arx ya está instalado en $VM (este lab necesita una VM sin él)"; exit 2
fi
echo "núcleo $(v uname -r) · systemd $(v systemctl --version | head -1) · lsm: $(v cat /sys/kernel/security/lsm)"

step "instalación: el .deb de esta rama, setup, base y servicio"
vsh "rm -rf /build && mkdir -p /build"
git archive "$REV" src packaging | limactl shell "$VM" sudo tar -x -C /build
vsh "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -qq update >/dev/null 2>&1; \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nftables iproute2 python3 >/dev/null 2>&1; \
     cd /build && packaging/build-deb.sh 2>&1 | tail -1 && \
     DEBIAN_FRONTEND=noninteractive apt-get -qq install -y ./dist/arx_all.deb >/dev/null 2>&1"
check "el paquete instala arx" vsh "dpkg-query -W -f='\${Status}' arx | grep -q 'install ok installed'"
# /var/log y /var/lib/arx en sistemas de ficheros propios (como en un servidor con /var aparte): cada apagado los desmonta
vsh "mkdir -p /srv/arxlab /mnt/arxlab-a /mnt/arxlab-b /var/lib/arx && mkdir -p -m 750 /var/log/arx && \
     truncate -s 1G /srv/arxlab/varlog.img /srv/arxlab/arxlib.img && \
     mkfs.ext4 -q -F /srv/arxlab/varlog.img && mkfs.ext4 -q -F /srv/arxlab/arxlib.img && \
     mount -o loop /srv/arxlab/varlog.img /mnt/arxlab-a && cp -a /var/log/. /mnt/arxlab-a/ && umount /mnt/arxlab-a && \
     mount -o loop /srv/arxlab/arxlib.img /mnt/arxlab-b && cp -a /var/lib/arx/. /mnt/arxlab-b/ && umount /mnt/arxlab-b && \
     echo '/srv/arxlab/varlog.img /var/log ext4 loop 0 0' >> /etc/fstab && \
     echo '/srv/arxlab/arxlib.img /var/lib/arx ext4 loop 0 0' >> /etc/fstab"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
own_fs() { [ "$(v findmnt -n -o SOURCE --target /var/log)" != "$(v findmnt -n -o SOURCE --target /)" ] && \
           [ "$(v findmnt -n -o SOURCE --target /var/lib/arx)" != "$(v findmnt -n -o SOURCE --target /)" ]; }
check "/var/log y /var/lib/arx, en sistemas de ficheros propios" own_fs
printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "require_key": false, "baseline_days": 1, "tier": "core", "min_sev": "high"}\n' \
  "$ACCT" "$KEY" | limactl shell "$VM" sudo sh -c 'umask 077; cat > /root/answers.json'
v arx setup --answers /root/answers.json >/dev/null 2>&1
v rm -f /root/answers.json
v arx recon >/dev/null 2>&1; v arx learn >/dev/null 2>&1; v arx learn --seal 2>&1 | tail -1
v arx service install </dev/null 2>&1 | tail -1
check "arx.service activo" within 60 v systemctl is-active -q arx
echo "consola de los apagados: $SERIAL_DIR"
vsh "mkdir -p /etc/systemd/journald.conf.d; printf '[Journal]\nForwardToConsole=yes\nTTYPath=/dev/hvc0\nMaxLevelConsole=info\n' \
  > /etc/systemd/journald.conf.d/50-lab-console.conf; systemctl restart systemd-journald"

step "A · sin protección: $REBOOTS apagados"
reboots "sin protección" sin
summary
span_summary
check "arx.service, parado en ≤ $STOP_MAX_S s en cada apagado" all_fast
check "el apagado entero, en ≤ $SPAN_MAX_S s cada vez" spans_ok
check "sin nada colgado ni forzado en la consola (desmontar, solo lectura, procesos matados, el diario)" no_trouble

step "A2 · sin protección: $STOPS veces systemctl stop (a veces con el guardián arrancando)"
TIMES=()
for i in $(seq "$STOPS"); do
  # cada parada, con el guardián en marcha (reset-failed: tantos arranques seguidos no los frena StartLimitBurst)
  v systemctl reset-failed arx >/dev/null 2>&1; v systemctl start arx
  within 60 v systemctl is-active -q arx || { TIMES+=("no"); continue; }
  sleep $((RANDOM % 15))
  s=$(v python3 -c 'import subprocess, time; t = time.monotonic(); r = subprocess.run(["systemctl", "stop", "arx"])
print("%.1f" % (time.monotonic() - t) if r.returncode == 0 else "no")')
  TIMES+=("${s:-no}")
done
v systemctl reset-failed arx >/dev/null 2>&1; v systemctl start arx
echo "  systemctl stop: ${TIMES[*]}"
check "cada systemctl stop, en ≤ $STOP_MAX_S s" all_fast

step "B · con protección: $REBOOTS apagados"
v arx protect on </dev/null 2>&1 | tail -1
check "la protección, puesta (systemctl stop se niega)" stop_refused arx
R0=$(refused_count)
S0=$(stops_crit)
reboots "con protección" con
summary
span_summary
check "arx.service, parado en ≤ $STOP_MAX_S s en cada apagado con la protección puesta" all_fast
check "el apagado entero, en ≤ $SPAN_MAX_S s cada vez con la protección puesta" spans_ok
check "sin nada colgado ni forzado en la consola, con la protección puesta" no_trouble
R1=$(refused_count)
check "ningún apagado se tomó por un intento de pararlo (avisos: ${R0:-0} → ${R1:-0})" test "${R1:-0}" = "${R0:-0}"
S1=$(stops_crit)
check "ningún apagado deja un «Arx se detuvo» crítico (${S0:-0} → ${S1:-0})" test "${S1:-0}" = "${S0:-0}"

step "C · con protección: un SIGTERM que no es un apagado sigue negado"
P=$(guard_pid)
sleep 20   # el guardián, ya en su bucle
v systemctl kill -s TERM --kill-whom=main arx
sleep 5
check "systemctl kill -s TERM: el mismo proceso sigue (pid $P)" test "$(guard_pid)" = "$P"
noted() { [ "$(refused_count)" -gt "${R1:-0}" ]; }
check "y queda anotado" within 30 noted

step "D · con protección: solo un apagado de verdad lo para, y uno cancelado lo vuelve a poner en marcha"
gate_shutdown() { v python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import selfprotect
print(bool((selfprotect.ask_gate({'op': 'status'}) or {}).get('shutdown')))"; }
# D1: una unidad con un nombre casi de apagado y Conflicts=arx.service
P=$(guard_pid)
R2=$(refused_count)
vsh "printf '[Unit]\nConflicts=arx.service\n[Service]\nType=oneshot\nExecStart=/bin/sleep 600\n' \
  > /etc/systemd/system/reboot.target-x.service; systemctl daemon-reload; systemctl start --no-block reboot.target-x.service"
sleep 15
check "reboot.target-x.service con Conflicts=arx.service: el guardián sigue (pid $P)" test "$(guard_pid)" = "$P"
noted2() { [ "$(refused_count)" -gt "${R2:-0}" ]; }
check "y lo anota" within 30 noted2
check "el gate no da a systemd poder sobre Arx" test "$(gate_shutdown)" = "False"
vsh "systemctl stop reboot.target-x.service; rm -f /etc/systemd/system/reboot.target-x.service; systemctl daemon-reload; \
  systemctl cancel" >/dev/null 2>&1
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
within 60 v systemctl is-active -q arx || true
sleep 20   # el guardián, ya en su bucle
# D2: un reinicio de verdad que se cancela al momento. Lo lanza una unidad sin dependencias por defecto (sigue viva
# aunque se paren las sesiones) y deja lo que ve en /var/lib; el lab lo lee tras reiniciar la VM (el agente de Lima no
# vuelve a conectar en ese mismo arranque)
P=$(guard_pid)
limactl shell "$VM" sudo tee /var/lib/arxlab-cancel.sh >/dev/null <<'SH'
#!/bin/sh
systemctl start --no-block reboot.target
sleep 1
systemctl cancel
sleep 60
{
  systemctl is-active arx
  systemctl show -p MainPID --value arx
  systemctl is-active arx-dnsearly
  python3 -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
print(bool((selfprotect.ask_gate({"op": "status"}) or {}).get("shutdown")))'
} > /var/lib/arxlab-cancel.txt
sync
SH
vsh "chmod 755 /var/lib/arxlab-cancel.sh; rm -f /var/lib/arxlab-cancel.txt; \
  systemd-run --unit=arxlab-cancel -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-cancel.sh" >/dev/null 2>&1
sleep 75
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
CANCEL=$(vsh "cat /var/lib/arxlab-cancel.txt 2>/dev/null" | tr '\n' ' ')
echo "  tras el reinicio cancelado: arx, su pid, el vigía y el permiso de systemd en el gate: $CANCEL (antes, pid $P)"
back() { set -- $CANCEL; [ "${1:-}" = active ] && [ "${2:-0}" != 0 ] && [ "${3:-}" = active ]; }
check "el guardián y el vigía, otra vez en marcha" back
cancelled() { vsh "grep -q 'a shutdown started and was cancelled\|un apagado empezó y se canceló' /var/lib/arx/incidents.jsonl"; }
check "y queda el aviso alto del apagado cancelado" within 60 cancelled
gate_off() { set -- $CANCEL; [ "${4:-}" = False ]; }
check "el gate ya no da a systemd poder sobre Arx" gate_off
# D3: la cancelación, lo más tarde posible. Una unidad del lab tarda 25 s en pararse y sujeta el apagado mientras todo
# lo demás se para (también lo que antes paraba al gate); a los 10 s se pregunta al gate, a los 20 s se cancela
within 60 v systemctl is-active -q arx || true
sleep 20   # el guardián, ya en su bucle
vsh "printf '[Unit]\nDescription=lab: tarda en pararse\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\nExecStop=/bin/sleep 25\n' \
  > /etc/systemd/system/arxlab-slowstop.service; systemctl daemon-reload; systemctl start arxlab-slowstop.service"
limactl shell "$VM" sudo tee /var/lib/arxlab-late.sh >/dev/null <<'SH'
#!/bin/sh
ask() {
  python3 -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
st = selfprotect.ask_gate({"op": "status"})
print("answers" if st else "silent", bool((st or {}).get("shutdown")))'
}
G=$(systemctl show -p MainPID --value arx-gate)
systemctl start --no-block reboot.target
sleep 10
{ ask; systemctl is-active arx ssh.service; } > /var/lib/arxlab-late-mid.txt
sleep 10
systemctl cancel
sleep 60
{ systemctl is-active arx; systemctl show -p MainPID --value arx; systemctl is-active arx-dnsearly
  systemctl is-active arx-gate; echo "$G"; systemctl show -p MainPID --value arx-gate; ask; } > /var/lib/arxlab-late.txt
sync
SH
vsh "chmod 755 /var/lib/arxlab-late.sh; rm -f /var/lib/arxlab-late.txt /var/lib/arxlab-late-mid.txt; \
  systemd-run --unit=arxlab-late -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-late.sh" >/dev/null 2>&1
sleep 95
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
MID=$(vsh "cat /var/lib/arxlab-late-mid.txt 2>/dev/null" | tr '\n' ' ')
LATE=$(vsh "cat /var/lib/arxlab-late.txt 2>/dev/null" | tr '\n' ' ')
vsh "systemctl disable --now arxlab-slowstop.service >/dev/null 2>&1; rm -f /etc/systemd/system/arxlab-slowstop.service; \
  systemctl daemon-reload"
echo "  a los 10 s del apagado (el gate, si contesta y si ve el apagado; arx y ssh): $MID"
echo "  tras cancelar a los 20 s (arx, su pid, el vigía, el gate, su pid antes y después, el gate): $LATE"
mid_ok() { set -- $MID; [ "${1:-}" = answers ] && [ "${2:-}" = True ] && [ "${3:-}" != active ] && [ "${4:-}" != active ]; }
check "a mitad del apagado, con el guardián y ssh ya parados, el gate contesta y lo da por apagado" mid_ok
late_back() { set -- $LATE; [ "${1:-}" = active ] && [ "${2:-0}" != 0 ] && [ "${3:-}" = active ] && [ "${4:-}" = active ]; }
check "tras la cancelación tardía, el guardián, el vigía y el gate, en marcha" late_back
gate_same() { set -- $LATE; [ -n "${5:-}" ] && [ "${5:-}" = "${6:-}" ]; }
check "el gate no llegó a pararse (el mismo proceso)" gate_same
late_free() { set -- $LATE; [ "${7:-}" = answers ] && [ "${8:-}" = False ]; }
check "y ya no da a systemd poder sobre Arx" late_free
two() { [ "$(vsh "grep -c 'a shutdown started and was cancelled\|un apagado empezó y se canceló' /var/lib/arx/incidents.jsonl")" -ge 2 ]; }
check "y deja también este aviso alto" within 60 two

# D4: un apagado que se queda a medias, con la protección puesta. Una unidad del lab no acaba nunca de pararse y sujeta
# el apagado antes de desmontar nada; lo lanza una unidad sin dependencias por defecto y deja lo que ve en /var/lib.
vsh "printf '[Unit]\nDescription=lab: no acaba de pararse\n[Service]\nExecStart=/bin/sleep infinity\nExecStop=/bin/sleep infinity\nTimeoutStopSec=infinity\n' \
  > /etc/systemd/system/arxlab-hold.service; \
  printf '[Unit]\nDescription=lab: arrastra el apagado\nDefaultDependencies=no\nRequires=shutdown.target final.target\n[Service]\nType=oneshot\nExecStart=/bin/true\n' \
  > /etc/systemd/system/arxlab-halfway.service; systemctl daemon-reload"
halfway() {   # $1: etiqueta; $2: lo que lanza el apagado; $3: segundos hasta mirar
  local f="/var/lib/arxlab-$1.txt"
  within 60 v systemctl is-active -q arx || true
  sleep 20
  v systemctl start arxlab-hold.service
  limactl shell "$VM" sudo tee "/var/lib/arxlab-$1.sh" >/dev/null <<SH
#!/bin/sh
ask() { python3 -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
print(bool((selfprotect.ask_gate({"op": "status"}) or {}).get("shutdown")))'; }
P=\$(systemctl show -p MainPID --value arx); G=\$(systemctl show -p MainPID --value arx-gate)
$2
sleep 30
{ systemctl is-active arx; ask; } > $f.mid
sleep $3
{ echo "\$P"; systemctl is-active arx; systemctl show -p MainPID --value arx; systemctl is-active arx-dnsearly
  echo "\$G"; systemctl show -p MainPID --value arx-gate; systemctl is-system-running
  [ -d "/proc/\$P" ] && echo alive || echo gone; } > $f
sync
SH
  vsh "chmod 755 /var/lib/arxlab-$1.sh; rm -f $f $f.mid; \
    systemd-run --unit=arxlab-$1 -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-$1.sh" >/dev/null 2>&1
  sleep $(( $3 + 50 ))
  limactl stop -f "$VM" >/dev/null 2>&1
  cp "$HOME/.lima/$VM/serialv.log" "$SERIAL_DIR/$1.log" 2>/dev/null
  limactl start "$VM" >/dev/null 2>&1
  within 180 running || true
  HALF_MID=$(vsh "cat $f.mid 2>/dev/null" | tr '\n' ' ')
  HALF=$(vsh "cat $f 2>/dev/null" | tr '\n' ' ')
  vsh "systemctl disable --now arxlab-hold.service >/dev/null 2>&1" || true
}
R3=$(refused_count)
halfway d4a "systemctl start --no-block arxlab-halfway.service" 100
echo "  D4a (shutdown.target y final.target como dependencia): a los 30 s arx y el gate: $HALF_MID"
echo "    al final (pid antes, arx, pid, vigía, gate antes y después, el sistema): $HALF"
# el guardián niega su parada: el mismo proceso sigue (systemd, que no puede con él, acaba dando la parada por fallida)
stayed() { set -- $HALF_MID; [ "${2:-}" = False ] && set -- $HALF && [ "${8:-}" = alive ]; }
check "D4a: no es un apagado: el guardián no se para y el gate no da poder a systemd" stayed
noted3() { [ "$(refused_count)" -gt "${R3:-0}" ]; }
check "D4a: y queda el aviso de que alguien intentó pararlo" within 60 noted3
halfway d4b "systemctl start --no-block --job-mode=replace-irreversibly reboot.target" $((STUCK_S + 40))
echo "  D4b (reboot.target, irreversible): a los 30 s arx y el gate: $HALF_MID"
echo "    al final (pid antes, arx, pid, vigía, gate antes y después, el sistema): $HALF"
went() { set -- $HALF_MID; [ "${1:-}" != active ] && [ "${2:-}" = True ]; }
check "D4b: el guardián se para con el apagado" went
returned() { set -- $HALF; [ "${2:-}" = active ] && [ "${3:-0}" != 0 ] && [ "${1:-a}" != "${3:-a}" ] && \
             [ "${4:-}" = active ] && [ "${5:-a}" = "${6:-b}" ] && [ "${7:-}" = stopping ]; }
check "D4b: a medias tras SHUTDOWN_STUCK_S, el guardián y el vigía vuelven; el gate, el mismo" returned
# mientras el apagado no termina, nada se escribe en el disco: el aviso sale por la consola (y por los canales)
STUCK_TEXT="more than 5 min without finishing; Arx is back on guard meanwhile"
stuck() { grep -aq "$STUCK_TEXT" "$SERIAL_DIR/d4b.log"; }
check "D4b: y queda el aviso alto de que el apagado no termina («${STUCK_TEXT}»)" stuck
vsh "rm -f /etc/systemd/system/arxlab-hold.service /etc/systemd/system/arxlab-halfway.service; systemctl daemon-reload"

# D5: lo que contesta en el socket privado de systemd no es systemd: un servicio del lab que habla D-Bus y dice
# «apagado», detrás de una unidad .socket: con Accept=no, con Accept=yes (PID 1 guarda la conexión aceptada) y con
# Accept=no y cada conexión aceptada también en el almacén de PID 1 (FDSTORE=1). systemd sigue en el suyo, movido; el
# lab le habla por el bus del sistema (busctl --system). Entre un caso y otro, la VM se reinicia.
limactl shell "$VM" sudo tee /usr/local/sbin/arxlab-bus >/dev/null <<'PY'
#!/usr/bin/python3
import array, os, socket, struct, sys, threading
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx import sdbus
JOBS = [(1, u, "start", "waiting", "/j/1", "/u/1") for u in ("reboot.target", "systemd-reboot.service",
                                                                 "shutdown.target")]
def serve(c):
    with c:
        buf = b""
        while b"\r\n" not in buf:
            buf += c.recv(256)
        c.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
        while b"BEGIN\r\n" not in buf:
            buf += c.recv(256)
        rest = buf.split(b"BEGIN\r\n", 1)[1]
        while True:
            while len(rest) < 16:
                got = c.recv(4096)
                if not got:
                    return
                rest += got
            blen, serial, flen = struct.unpack_from("<III", rest, 4)
            total = 16 + flen + ((-(16 + flen)) % 8) + blen
            while len(rest) < total:
                rest += c.recv(4096)
            r = sdbus._Reader(rest, 12)
            fields = dict(r.read("a(yv)"))
            r.align(8)
            member, rest = fields.get(3), rest[total:]
            body = sdbus._Writer()
            if member == "ListJobs":
                sig = "a(usssoo)"; body.write(sig, JOBS)
            elif member == "Get":
                sig = "v"; body.write(sig, ("s", "stopping"))
            elif member == "GetAll":
                sig = "a{sv}"; body.write(sig, [("ActiveState", ("s", "active"))])
            else:
                sig = "o"; body.write(sig, "/org/freedesktop/systemd1/job/1")
            h = sdbus._Writer()
            h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(body.b), 99)
            h.write("a(yv)", [(5, ("u", serial)), (8, ("g", sig))])
            h.align(8)
            c.sendall(bytes(h.b) + bytes(body.b))
def fdstore(c):
    addr = os.environ["NOTIFY_SOCKET"]
    addr = "\0" + addr[1:] if addr.startswith("@") else addr
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as n:
        n.sendmsg([b"FDSTORE=1"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [c.fileno()]))], 0, addr)
mode = sys.argv[1]
if mode == "conn":                       # Accept=yes: una conexión, la de esta instancia
    serve(socket.socket(fileno=3))
    sys.exit(0)
L = socket.socket(fileno=3)              # Accept=no: el socket en escucha que le pasa systemd
while True:
    c, _ = L.accept()
    if mode == "fdstore":                # y cada conexión aceptada, también al almacén de PID 1
        fdstore(c)
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
v chmod 755 /usr/local/sbin/arxlab-bus
rb() { v busctl --system "$@"; }
mainpid() { rb get-property org.freedesktop.systemd1 "/org/freedesktop/systemd1/unit/$1" org.freedesktop.systemd1.Service MainPID | awk '{print $2}'; }
bus_events() { vsh "grep -c '\"self_systemd_bus\"' /var/lib/arx/gate_events.jsonl 2>/dev/null || true" | tail -1; }
d5() {   # $1: no | yes | fdstore
  local start units
  within 60 v systemctl is-active -q arx || true
  sleep 20
  case "$1" in
    no) units="printf '[Socket]\nListenStream=/run/systemd/private\nAccept=no\n' > /etc/systemd/system/arxlab-bus.socket; \
          printf '[Service]\nExecStart=/usr/local/sbin/arxlab-bus listen\n' > /etc/systemd/system/arxlab-bus.service"
        start=arxlab-bus.socket ;;
    yes) units="printf '[Socket]\nListenStream=/run/systemd/private\nAccept=yes\n' > /etc/systemd/system/arxlab-bus.socket; \
          printf '[Service]\nExecStart=/usr/local/sbin/arxlab-bus conn\n' > /etc/systemd/system/arxlab-bus@.service"
        start=arxlab-bus.socket ;;
    fdstore) units="printf '[Socket]\nListenStream=/run/systemd/private\nAccept=no\n' > /etc/systemd/system/arxlab-bus.socket; \
          printf '[Service]\nExecStart=/usr/local/sbin/arxlab-bus fdstore\nNotifyAccess=all\nFileDescriptorStoreMax=256\n' \
          > /etc/systemd/system/arxlab-bus.service"
        start=arxlab-bus.socket ;;
  esac
  vsh "$units; printf '[Unit]\nConflicts=arx.service arx-dnsearly.service\n[Service]\nExecStart=/bin/sleep 600\n' \
    > /etc/systemd/system/arxlab-conflict.service; systemctl daemon-reload"
  P5=$(mainpid arx_2eservice); W5=$(mainpid arx_2ddnsearly_2eservice); E5=$(bus_events)
  v mv /run/systemd/private /run/systemd/private.real
  rb call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StartUnit ss "$start" replace >/dev/null
  sleep 3
  rb call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StartUnit ss arxlab-conflict.service replace >/dev/null
  sleep 110
  alive5() { v test -d "/proc/${P5:-0}" -a -d "/proc/${W5:-0}" -a "${P5:-0}" != 0 -a "${W5:-0}" != 0; }
  echo "  D5 ($1): el guardián (pid $P5) y el vigía (pid $W5), 110 s después: $(alive5 && echo siguen || echo no)"
  check "D5 ($1): con otro al otro lado del socket de systemd, el guardián y el vigía no se van" alive5
  said5() { [ "$(bus_events)" -gt "${E5:-0}" ]; }
  check "D5 ($1): el gate lo ve y lo avisa" within 60 said5
  vsh "grep '\"self_systemd_bus\"' /var/lib/arx/gate_events.jsonl | tail -1 | cut -c1-160" | sed 's/^/    /'
  if [ "$1" = no ]; then   # el hallazgo (alto) del guardián: uno por hora, así que se mira en el primer caso
    check "D5: y queda el aviso alto en el registro" within 120 bus_said
  fi
  rb call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss arxlab-conflict.service replace >/dev/null 2>&1
  rb call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss "$start" replace >/dev/null 2>&1
  vsh "rm -f /run/systemd/private; mv /run/systemd/private.real /run/systemd/private; \
    rm -f /etc/systemd/system/arxlab-bus.* /etc/systemd/system/arxlab-bus@.service /etc/systemd/system/arxlab-conflict.service; \
    systemctl daemon-reload"
  limactl stop -f "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
  within 180 running || true
}
bus_said() { vsh "grep -q 'is not systemd\|no es systemd' /var/lib/arx/incidents.jsonl"; }
d5 no
d5 yes
d5 fdstore

# D6: un soft-reboot conserva /run (y la marca del apagado que seguía el gate): tras él, ni un aviso de un apagado
# cancelado o que no termina, ni la marca, y Arx en marcha
false_alerts() { vsh "grep -c 'was cancelled\|se canceló\|more than 5 min\|más de 5 min' /var/lib/arx/incidents.jsonl 2>/dev/null || true" | tail -1; }
within 60 v systemctl is-active -q arx || true
sleep 20
F6=$(false_alerts)
v systemctl --no-block soft-reboot >/dev/null 2>&1
sleep 30
within 240 running || true
within 60 v systemctl is-active -q arx || true
sleep 60
check "D6: tras un soft-reboot, Arx en marcha" v systemctl is-active -q arx arx-gate
# testigo: /run/arx existe (Arx en marcha, la comprobación de arriba): que falte la marca dice algo
check "D6: sin la marca del apagado" v sh -c 'test -d /run/arx && test ! -e /run/arx/shutdown-seen'
check "D6: y sin ningún aviso de un apagado cancelado o sin terminar (${F6:-0} → $(false_alerts))" \
  test "$(false_alerts)" = "${F6:-0}"

# D7: un reinicio cancelado en el que el primer arranque del guardián falla (una vez, por una dependencia del lab: así
# no lo rearranca su Restart=): el gate lo vuelve a intentar con una espera que crece, y el aviso dice lo que volvió
vsh "mkdir -p /etc/systemd/system/arx.service.d; rm -f /run/arxlab-once; \
  printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c \"test -e /run/arxlab-once || { touch /run/arxlab-once; exit 1; }\"\n' \
  > /etc/systemd/system/arxlab-dep.service; \
  printf '[Unit]\nRequires=arxlab-dep.service\nAfter=arxlab-dep.service\n' \
  > /etc/systemd/system/arx.service.d/99-arxlab-once.conf; systemctl daemon-reload"
B7=$(vsh "grep -c 'Arx is back (\|Arx ha vuelto (' /var/lib/arx/incidents.jsonl 2>/dev/null || true" | tail -1)
limactl shell "$VM" sudo tee /var/lib/arxlab-once.sh >/dev/null <<'SH'
#!/bin/sh
systemctl start --no-block reboot.target
sleep 1
systemctl cancel
sleep 60
{ systemctl is-active arx; test -e /run/arxlab-once && echo fallo-una-vez || echo sin-fallo; } > /var/lib/arxlab-once.txt
# sin la dependencia del lab antes del reinicio siguiente (tras la cancelación ssh no vuelve: se quita desde aquí), para
# que en ese arranque arx.service arranque como siempre
rm -f /etc/systemd/system/arx.service.d/99-arxlab-once.conf /etc/systemd/system/arxlab-dep.service
systemctl daemon-reload
sync
SH
vsh "chmod 755 /var/lib/arxlab-once.sh; rm -f /var/lib/arxlab-once.txt; \
  systemd-run --unit=arxlab-once -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-once.sh" >/dev/null 2>&1
sleep 75
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
ONCE=$(vsh "cat /var/lib/arxlab-once.txt 2>/dev/null" | tr '\n' ' ')
echo "  D7, lo que pasó (arranque anterior):"
vsh "journalctl -b -1 -o short-monotonic --no-pager -u arx -u arxlab-dep -u arx-gate 2>/dev/null | \
  grep -E 'Start|Stop|Failed|Dependency|arxlab|Deactivated|canceled' | tail -14; \
  grep -a 'self_shutdown' /var/lib/arx/gate_events.jsonl | tail -3 | cut -c1-200" | sed 's/^/    /'
echo "  D7: tras cancelar (arx, el primer arranque): $ONCE"
once_ok() { set -- $ONCE; [ "${1:-}" = active ] && [ "${2:-}" = fallo-una-vez ]; }
check "D7: el primer arranque falla y el gate lo vuelve a arrancar" once_ok
back7() { [ "$(vsh "grep -c 'Arx is back (arx.service\|Arx ha vuelto (arx.service' /var/lib/arx/incidents.jsonl" | tail -1)" -gt "${B7:-0}" ]; }
check "D7: el aviso dice lo que volvió" within 90 back7

# D7b: la cancelación en distintos momentos, también mientras el guardián decide su parada: tras cada una, Arx en marcha
within 60 v systemctl is-active -q arx || true
sleep 10
limactl shell "$VM" sudo tee /var/lib/arxlab-cancels.sh >/dev/null <<'SH'
#!/bin/sh
: > /var/lib/arxlab-cancels.txt
for d in 0.1 0.2 0.3 0.5 0.8; do
  systemctl start --no-block reboot.target
  sleep "$d"
  systemctl cancel
  sleep 40
  echo "$d $(systemctl is-active arx)" >> /var/lib/arxlab-cancels.txt
done
sync
SH
vsh "chmod 755 /var/lib/arxlab-cancels.sh; systemd-run --unit=arxlab-cancels -p DefaultDependencies=no --collect \
  /bin/sh /var/lib/arxlab-cancels.sh" >/dev/null 2>&1
sleep 260
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
CANCELS=$(vsh "cat /var/lib/arxlab-cancels.txt 2>/dev/null" | tr '\n' ' ')
echo "  D7b: (espera antes de cancelar, arx 40 s después): ${CANCELS}"
cancels_ok() { [ "$(echo "$CANCELS" | grep -o ' active' | wc -l | tr -d ' ')" = 5 ]; }
check "D7b: tras cancelar en cualquier momento, Arx en marcha" cancels_ok

# E1: sin ningún apagado, /var/log/arx se borra y después se sustituye por otro: no es un reposo. Arx sigue escribiendo,
# vuelve a crear lo borrado con sus permisos y lo avisa en crítico
within 60 v systemctl is-active -q arx || true
sleep 20
v rm -rf /var/log/arx
gone_back() { v test -d /var/log/arx && [ "$(vsh "stat -c %a /var/log/arx")" = 750 ]; }
check "E1: /var/log/arx borrado con Arx en marcha: lo vuelve a crear con sus permisos" within 150 gone_back
said_gone() { vsh "grep -q 'was deleted while Arx was running' /var/lib/arx/incidents.jsonl"; }
check "E1: y lo avisa en crítico" within 150 said_gone
vsh "mv /var/log/arx /var/log/arx.old && mkdir -m 750 /var/log/arx"
said_repl() { vsh "grep -q 'was replaced by another directory while Arx was running' /var/lib/arx/incidents.jsonl"; }
check "E1: sustituido por otro: lo avisa en crítico" within 150 said_repl
no_rest() { ! vsh "journalctl -b --no-pager -u arx -u arx-gate | grep -q 'is not the directory of this boot'"; }
check "E1: y nadie queda en reposo (ni un aviso de directorio desmontado)" no_rest
vsh "rm -rf /var/log/arx.old"

# E5: sin ningún apagado, otro sistema de ficheros montado sobre /var/log/arx: no es un desmontaje (su unidad de montaje
# sigue en marcha) ni un montaje esperado. Con todo en marcha, el guardián y el gate lo avisan en crítico y no lo toman:
# se lo quitan de delante en su espacio de montajes y siguen con su directorio; un guardián que vuelve a arrancar con él
# encima tampoco espera ni queda en reposo
within 60 v systemctl is-active -q arx || true
v mount -t tmpfs -o mode=750 arxlab-encima /var/log/arx
COVERED="there is something mounted over /var/log/arx"
said_cov() { vsh "grep '$COVERED' /var/lib/arx/incidents.jsonl | grep -q '\"sev\": *\"crit\"'"; }
check "E5: otro sistema de ficheros sobre /var/log/arx con Arx en marcha: lo avisa en crítico" within 150 said_cov
gate_cov() { vsh "grep -q '\"self_place_covered\"' /var/lib/arx/gate_events.jsonl"; }
check "E5: el gate también lo ve" gate_cov
# el guardián, muerto con la ventana abierta (SIGKILL): su Restart= lo vuelve a arrancar con el otro encima
UNL5=$(unlock 5)
echo "  E5, la ventana: $UNL5"
P5=$(guard_pid); G5=$(gate_pid); T5=$(vsh "date +%s")
v kill -KILL "$P5"
new_guard() { local p; p=$(guard_pid); [ -n "$p" ] && [ "$p" != 0 ] && [ "$p" != "$P5" ] && v systemctl is-active -q arx; }
check "E5: el guardián muerto vuelve a arrancar con el otro sistema de ficheros encima (antes, pid $P5)" within 60 new_guard
P5b=$(guard_pid)
sleep 150
e5_ok() { [ "$(guard_pid)" = "$P5b" ] && v systemctl is-active -q arx arx-dnsearly && [ "$(gate_pid)" = "$G5" ] && \
          [ "$(v findmnt -n -o FSTYPE /var/log/arx)" = tmpfs ] && \
          ! vsh "journalctl --since @$T5 -u arx -u arx-gate --no-pager | grep -q 'is not the directory of this boot'"; }
check "E5: y no espera ni queda en reposo: sigue con su directorio (el mismo guardián después, el mismo gate)" e5_ok
acct protect lock >/dev/null 2>&1 || true
v umount /var/log/arx

# E6: otro sistema de ficheros encima de /var/lib/arx (con un estado falso dentro), con el gate en marcha, y después
# con el guardián y el gate que vuelven a arrancar con él encima: no se toma. Lo avisan en crítico, el gate no vuelve a
# arrancar por ello, y lo que escriben va a su directorio (debajo, que el lab mira montando la misma imagen aparte);
# en lo de encima, nada de Arx. La ventana se abre antes (la orden lee el estado de verdad)
within 60 v systemctl is-active -q arx || true
UNL6=$(unlock 10)
echo "  E6, la ventana: $UNL6"
LOOP6=$(vsh "losetup -j /srv/arxlab/arxlib.img | cut -d: -f1 | head -1")
vsh "mkdir -p /mnt/arxlab-real6 && mount $LOOP6 /mnt/arxlab-real6"
G6=$(gate_pid); P6=$(guard_pid)
vsh "mount -t tmpfs -o mode=700 arxlab-encima6 /var/lib/arx && printf '{\"mode\": \"observe\"}\n' > /var/lib/arx/mode.json"
COVERED6="there is something mounted over /var/lib/arx"
real_said6() { vsh "grep '$COVERED6' /mnt/arxlab-real6/incidents.jsonl | grep -q '\"sev\": *\"crit\"'"; }
check "E6: otro sistema de ficheros sobre /var/lib/arx: lo avisa en crítico, en su directorio (debajo)" within 150 real_said6
nothing_on_top6() { [ "$(vsh "ls -A /var/lib/arx" | tr '\n' ' ')" = "mode.json " ]; }
kept6() { [ "$(gate_pid)" = "$G6" ] && nothing_on_top6; }
sleep 30
check "E6: el gate no vuelve a arrancar por ello (pid $G6) y en lo de encima no escribe nada" kept6
echo "  E6, en lo de encima: $(vsh 'ls -A /var/lib/arx' | tr '\n' ' ')"
T6=$(vsh "date +%s")
# primero el guardián y después el gate (sin TPM, los secretos de los códigos viven en la memoria de los dos: el
# guardián que vuelve los toma del gate, y el gate que vuelve, del guardián)
v kill -KILL "$P6"
guard6() { local p; p=$(guard_pid); [ "$p" != "$P6" ] && [ "$p" != 0 ] && v systemctl is-active -q arx; }
check "E6: el guardián, muerto con la ventana abierta, vuelve a arrancar con él encima" within 60 guard6
sleep 20
v systemctl restart arx-gate
gate6() { local g; g=$(gate_pid); [ "$g" != "$G6" ] && [ "$g" != 0 ] && v systemctl is-active -q arx-gate && secrets_back; }
check "E6: y el gate, reiniciado con él encima, con los secretos de los códigos de vuelta" within 90 gate6
sleep 60
below6() { vsh "test \$(stat -c %Y /mnt/arxlab-real6/gate_state.json) -ge $T6" && nothing_on_top6; }
check "E6: y siguen en su directorio: el gate que arranca escribe debajo, y en lo de encima nada de Arx" below6
no_wait6() { ! vsh "journalctl --since @$T6 -u arx -u arx-gate --no-pager | grep -q 'is not the directory of this boot'"; }
check "E6: sin quedarse esperando ni en reposo" no_wait6
root6() { local g; g=$(gate_pid); vsh "nsenter -t $g -m findmnt -n -r -o FSROOT,FSTYPE,OPTIONS --mountpoint /var/lib/arx | tail -1"; }
gate_root6() { local r; r=$(root6); case "$r" in "/ ext4 rw"*) return 0;; *) echo "    gate: $r"; return 1;; esac; }
check "E6: en el espacio de montajes del gate, /var/lib/arx es la raíz de su montaje (el suyo, de escritura)" gate_root6
acct protect lock >/dev/null 2>&1 || true
vsh "umount /var/lib/arx; umount -l /mnt/arxlab-real6"

# E7: otro sistema de ficheros encima de /etc/arx con una configuración falsa (la protección, quitada), con el gate en
# marcha, y con el guardián y el gate que vuelven a arrancar con él encima: no se toma. Lo avisan en crítico, y con la
# ventana ya cerrada la protección sigue puesta (un SIGTERM que no es un apagado sigue negado)
within 60 v systemctl is-active -q arx || true
UNL7=$(unlock 3)
echo "  E7, la ventana: $UNL7"
T7=$(vsh "date +%s"); G7=$(gate_pid); P7=$(guard_pid)
vsh "mkdir -p /run/arxlab-etc && printf '{\"lang\": \"en\", \"protect\": {\"enabled\": false}}\n' > /run/arxlab-etc/config.json && \
     mount -t tmpfs -o mode=700 arxlab-encima7 /etc/arx && cp /run/arxlab-etc/config.json /etc/arx/config.json"
v kill -KILL "$P7"
guard7() { local p; p=$(guard_pid); [ "$p" != "$P7" ] && [ "$p" != 0 ] && v systemctl is-active -q arx; }
check "E7: el guardián vuelve a arrancar con él encima" within 60 guard7
sleep 20
v systemctl restart arx-gate
gate7() { local g; g=$(gate_pid); [ "$g" != "$G7" ] && [ "$g" != 0 ] && v systemctl is-active -q arx-gate && secrets_back; }
check "E7: y el gate, con los secretos de los códigos de vuelta" within 90 gate7
COVERED7="there is something mounted over /etc/arx"
said7() { vsh "grep '$COVERED7' /var/lib/arx/incidents.jsonl | grep -q '\"sev\": *\"crit\"'"; }
check "E7: otro sistema de ficheros sobre /etc/arx: lo avisa en crítico" within 150 said7
left7=$(( 200 - ($(vsh "date +%s") - T7) )); [ "$left7" -gt 0 ] && sleep "$left7"   # la ventana, ya cerrada
P7b=$(guard_pid)
v systemctl kill -s TERM --kill-whom=main arx
sleep 8
check "E7: con la ventana cerrada, la protección sigue puesta: el SIGTERM no para al guardián (pid $P7b)" \
  test "$(guard_pid)" = "$P7b"
vsh "umount /etc/arx; rm -rf /run/arxlab-etc"

# E9: otro directorio del MISMO disco montado sobre /var/lib/arx (mount --bind, con un estado falso dentro): el mismo
# dispositivo, otro montaje. Como otro sistema de ficheros: lo avisan en crítico, no lo toman, lo que escriben va a su
# directorio (debajo) y, en el espacio de montajes del gate, /var/lib/arx vuelve a ser la raíz de su montaje
within 60 v systemctl is-active -q arx || true
UNL9=$(unlock 10)
echo "  E9, la ventana: $UNL9"
LOOP9=$(vsh "losetup -j /srv/arxlab/arxlib.img | cut -d: -f1 | head -1")
[ -n "$LOOP9" ] || { sleep 10; LOOP9=$(vsh "losetup -j /srv/arxlab/arxlib.img | cut -d: -f1 | head -1"); }
check "E9: la imagen de /var/lib/arx, montada también aparte ($LOOP9)" test -n "$LOOP9"
vsh "mkdir -p /mnt/arxlab-real9 && mount $LOOP9 /mnt/arxlab-real9 && mkdir -p -m 700 /mnt/arxlab-real9/.arxlab-falso9 && \
     printf '{\"mode\": \"observe\"}\n' > /mnt/arxlab-real9/.arxlab-falso9/mode.json"
# el aviso, una vez por hora y directorio (el de E6 pudo ser en esta hora): lo que lo prueba es el evento del gate,
# nuevo, y el aviso crítico de /var/lib/arx en su directorio
COVERED9="there is something mounted over /var/lib/arx"
covered9() { vsh "grep '\"self_place_covered\"' /mnt/arxlab-real9/gate_events.jsonl 2>/dev/null | grep -c '/var/lib/arx' || true" | tail -1; }
C9=$(covered9); G9=$(gate_pid); P9=$(guard_pid)
vsh "mount --bind /mnt/arxlab-real9/.arxlab-falso9 /var/lib/arx"
said9() { [ "$(covered9)" -gt "${C9:-0}" ] && \
          vsh "grep '$COVERED9' /mnt/arxlab-real9/incidents.jsonl | grep -q '\"sev\": *\"crit\"'"; }
check "E9: otro directorio del mismo disco sobre /var/lib/arx: lo avisa en crítico, en su directorio (debajo)" within 150 said9
nothing_on_top9() { [ "$(vsh "ls -A /var/lib/arx" | tr '\n' ' ')" = "mode.json " ]; }
sleep 30
kept9() { [ "$(gate_pid)" = "$G9" ] && nothing_on_top9; }
check "E9: el gate no vuelve a arrancar por ello (pid $G9) y en lo de encima no escribe nada" kept9
# en el espacio de montajes del gate: arriba, la raíz del sistema de ficheros de /var/lib/arx, de lectura y escritura
root9() { local g; g=$(gate_pid); vsh "nsenter -t $g -m findmnt -n -r -o FSROOT,OPTIONS --mountpoint /var/lib/arx | tail -1"; }
gate_root9() { local r; r=$(root9); case "$r" in "/ rw"*) return 0;; *) echo "    gate: $r"; return 1;; esac; }
check "E9: en el gate, /var/lib/arx sigue siendo la raíz de su montaje (el de ReadWritePaths), de escritura" gate_root9
T9=$(vsh "date +%s")
v kill -KILL "$P9"
guard9() { local p; p=$(guard_pid); [ "$p" != "$P9" ] && [ "$p" != 0 ] && v systemctl is-active -q arx; }
check "E9: el guardián, muerto con la ventana abierta, vuelve a arrancar con él encima" within 60 guard9
sleep 20
v systemctl restart arx-gate
gate9() { local g; g=$(gate_pid); [ "$g" != "$G9" ] && [ "$g" != 0 ] && v systemctl is-active -q arx-gate && secrets_back; }
check "E9: y el gate, reiniciado con él encima, con los secretos de los códigos de vuelta" within 90 gate9
sleep 60
below9() { vsh "test \$(stat -c %Y /mnt/arxlab-real9/gate_state.json) -ge $T9" && nothing_on_top9; }
check "E9: el gate que arranca con él encima escribe debajo, y en lo de encima nada de Arx" below9
check "E9: y en su espacio de montajes, /var/lib/arx es otra vez la raíz de su montaje, de escritura" gate_root9
no_wait9() { ! vsh "journalctl --since @$T9 -u arx -u arx-gate --no-pager | grep -q 'is not the directory of this boot'"; }
check "E9: sin quedarse esperando ni en reposo" no_wait9
acct protect lock >/dev/null 2>&1 || true
vsh "umount /var/lib/arx; rm -rf /mnt/arxlab-real9/.arxlab-falso9; umount -l /mnt/arxlab-real9"

# E10: otro directorio del mismo disco montado sobre /etc/arx con una configuración falsa (la protección, quitada), con
# Arx en marcha y al volver a arrancar: no se toma. Con la ventana ya cerrada, la protección sigue puesta
within 60 v systemctl is-active -q arx || true
UNL10=$(unlock 3)
echo "  E10, la ventana: $UNL10"
T10=$(vsh "date +%s"); G10=$(gate_pid); P10=$(guard_pid)
cov10() { vsh "grep '\"self_place_covered\"' /var/lib/arx/gate_events.jsonl 2>/dev/null | grep -c '/etc/arx' || true" | tail -1; }
C10=$(cov10)
vsh "mkdir -p -m 700 /etc/arxlab-falso10 && printf '{\"lang\": \"en\", \"protect\": {\"enabled\": false}}\n' \
     > /etc/arxlab-falso10/config.json && mount --bind /etc/arxlab-falso10 /etc/arx"
v kill -KILL "$P10"
guard10() { local p; p=$(guard_pid); [ "$p" != "$P10" ] && [ "$p" != 0 ] && v systemctl is-active -q arx; }
check "E10: el guardián vuelve a arrancar con él encima" within 60 guard10
sleep 20
v systemctl restart arx-gate
gate10() { local g; g=$(gate_pid); [ "$g" != "$G10" ] && [ "$g" != 0 ] && v systemctl is-active -q arx-gate && secrets_back; }
check "E10: y el gate, con los secretos de los códigos de vuelta" within 90 gate10
COVERED10="there is something mounted over /etc/arx"
said10() { [ "$(cov10)" -gt "${C10:-0}" ] && vsh "grep '$COVERED10' /var/lib/arx/incidents.jsonl | grep -q '\"sev\": *\"crit\"'"; }
check "E10: otro directorio del mismo disco sobre /etc/arx: lo avisa en crítico" within 150 said10
etc10() { local g; g=$(gate_pid); ! vsh "nsenter -t $g -m findmnt -n -r -o FSROOT --target /etc/arx | grep -q arxlab-falso10"; }
check "E10: en el espacio de montajes del gate, /etc/arx es el suyo" etc10
left10=$(( 200 - ($(vsh "date +%s") - T10) )); [ "$left10" -gt 0 ] && sleep "$left10"   # la ventana, ya cerrada
P10b=$(guard_pid)
v systemctl kill -s TERM --kill-whom=main arx
sleep 8
check "E10: con la ventana cerrada, la protección sigue puesta: el SIGTERM no para al guardián (pid $P10b)" \
  test "$(guard_pid)" = "$P10b"
vsh "umount /etc/arx; rm -rf /etc/arxlab-falso10"

# E11: montado y quitado una y otra vez sobre /var/lib/arx (otro directorio del mismo disco), deprisa, durante 2 min con
# Arx en marcha: en lo de encima no escribe nada, y lo suyo sigue llegando a su directorio
within 60 v systemctl is-active -q arx || true
LOOP11=$(vsh "losetup -j /srv/arxlab/arxlib.img | cut -d: -f1 | head -1")
vsh "mkdir -p /mnt/arxlab-real11 && mount $LOOP11 /mnt/arxlab-real11 && mkdir -p -m 700 /mnt/arxlab-real11/.arxlab-falso11 && \
     touch /mnt/arxlab-real11/.arxlab-falso11/.marca"
G11=$(gate_pid); T11=$(vsh "date +%s")
vsh 'end=$(($(date +%s) + 120)); n=0; while [ $(date +%s) -lt $end ]; do
       mount --bind /mnt/arxlab-real11/.arxlab-falso11 /var/lib/arx && n=$((n + 1)); sleep 0.4
       umount -l /var/lib/arx; sleep 0.3; done; echo "  E11: $n veces montado y quitado"'
NEW11=$(vsh "find /mnt/arxlab-real11/.arxlab-falso11 -mindepth 1 ! -name .marca | wc -l")
echo "  E11: en lo de encima, de Arx: $NEW11 $(vsh 'ls -A /mnt/arxlab-real11/.arxlab-falso11' | tr '\n' ' ')"
check "E11: montado y quitado una y otra vez: en lo de encima no escribe nada" test "$NEW11" = 0
sleep 30
mine11() { v systemctl is-active -q arx arx-gate && [ "$(gate_pid)" = "$G11" ] && \
           vsh "test \$(stat -c %Y /mnt/arxlab-real11/gate_state.json) -ge $T11"; }
check "E11: y lo suyo sigue llegando a su directorio (el mismo gate, pid $G11)" within 120 mine11
vsh "rm -rf /mnt/arxlab-real11/.arxlab-falso11; umount -l /mnt/arxlab-real11"

# E12: un apagado pedido y cancelado (systemctl start poweroff.target, con una unidad que tarda en pararse y lo sujeta;
# systemctl cancel a los 10 s): arx.service se para con el sistema parándose, y vuelve en el mismo arranque. Lo dice en
# crítico una vez (al volver el guardián o, si vuelve con el sistema aún parándose, la comprobación de los 10 min, que
# no arrastra nada al arrancar). Lo mira un guion de la VM; el lab lo lee tras reiniciarla (sshd no vuelve solo)
within 60 v systemctl is-active -q arx || true
sleep 20
vsh "printf '[Unit]\nDescription=lab: tarda en pararse\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\nExecStop=/bin/sleep 25\n' \
  > /etc/systemd/system/arxlab-slowstop.service; systemctl daemon-reload; systemctl start arxlab-slowstop.service"
limactl shell "$VM" sudo tee /var/lib/arxlab-d4.sh >/dev/null <<'SH'
#!/bin/sh
out=/var/lib/arxlab-d4.txt
said() { n=$(grep -c 'did not happen\|no ocurrió' /var/lib/arx/incidents.jsonl 2>/dev/null); echo "${n:-0}"; }
checks() { for t in $(systemctl list-units --all --type=timer --plain --no-legend 'run-*' | awk '{print $1}'); do
             u=$(systemctl show -p Unit --value "$t")
             systemctl show -p ExecStart --value "$u" | grep -q shutdown-check && \
               echo "$t conflicts=[$(systemctl show -p Conflicts --value "$t")]"; done | tr '\n' ' '; }
anchors() { python3 -I -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm
a = bpflsm.anchor_entries() or []
print("anclas=%d/%d" % (sum(x["kind"] == 1 for x in a), sum(x["kind"] == 2 for x in a)))' 2>/dev/null || echo anclas=?; }
echo "antes $(said)" > $out
systemctl start --no-block poweroff.target
sleep 10
echo "parando $(systemctl is-active arx) $(test -e /run/arx/stopped-for-shutdown.json && echo marca || echo sin-marca) $(checks)" >> $out
systemctl cancel
sleep 120
echo "vuelta $(systemctl is-active arx) $(systemctl is-system-running) $(said) $(anchors) $(checks)" >> $out
sync
sleep 540
echo "despues $(systemctl is-active arx) $(systemctl is-system-running) $(said) $(test -e /run/arx/stopped-for-shutdown.json && echo marca || echo sin-marca) $(anchors) $(checks)" >> $out
sync
SH
vsh "chmod 755 /var/lib/arxlab-d4.sh; rm -f /var/lib/arxlab-d4.txt; \
  systemd-run --unit=arxlab-d4 -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-d4.sh" >/dev/null 2>&1
sleep 700
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1
within 180 running || true
D4OUT=$(vsh "cat /var/lib/arxlab-d4.txt 2>/dev/null")
echo "$D4OUT" | sed 's/^/  E12: /'
d4_line() { echo "$D4OUT" | awk -v k="$1" '$1 == k'; }
# (las unidades de systemd-run se llaman run-r<hex> en systemd 255 y run-p<pid>-i<n> en el 257)
stopped12() { set -- $(d4_line parando); [ "${2:-}" != active ] && [ "${3:-}" = marca ] && echo "$*" | grep -q 'run-.*timer' && \
              ! echo "$*" | grep -q 'conflicts=\[[^]]*shutdown.target'; }
check "E12: parado con el sistema parándose: su marca y la comprobación de los 10 min, que el apagado no para" stopped12
back12() { set -- $(d4_line vuelta); [ "${2:-}" = active ] && echo "${3:-}" | grep -qE 'running|degraded'; }
check "E12: tras cancelarlo, Arx otra vez en marcha y el sistema en marcha" back12
once12() { local a b; a=$(d4_line antes | awk '{print $2}'); set -- $(d4_line despues)
           [ "${2:-}" = active ] && echo "${3:-}" | grep -qE 'running|degraded' && [ "${4:-0}" -eq $(( ${a:-0} + 1 )) ] && \
           [ "${5:-}" = sin-marca ] && ! echo "$*" | grep -q 'run-.*timer'; }
check "E12: el apagado que no ocurrió, dicho en crítico una vez; la comprobación ya corrió y nada más" once12
crit12() { vsh "grep 'did not happen\|no ocurrió' /var/lib/arx/incidents.jsonl | tail -1 | grep -q '\"sev\": *\"crit\"'"; }
check "E12: y el aviso es crítico" crit12
# la parada, anclada por el gate en el conjunto fijado (de la parada y ya vista): lo que el guardián compara con el registro
anchor12() { d4_line despues | grep -q 'anclas=1/1'; }
check "E12: la parada, anclada en el núcleo y marcada como vista al decirlo" anchor12
vsh "systemctl disable --now arxlab-slowstop.service >/dev/null 2>&1; rm -f /etc/systemd/system/arxlab-slowstop.service \
  /var/lib/arxlab-d4.sh /var/lib/arxlab-d4.txt; systemctl daemon-reload"

# E13: lo que Arx escribe por descriptor y por ruta (safepath, la cuarentena, una copia de recuperación y la exportación),
# desde un proceso de root con su propio espacio de montajes (como los servicios de Arx; unshare) y desde uno en el del
# sistema: sin nada encima, todo en su sitio; con otro sistema de ficheros montado sobre /var/lib/arx y /var/log/arx
# DESPUÉS de abrir el fichero de exportación, el primero se lo quita de delante y escribe en su directorio (debajo, que
# el lab mira montando las imágenes aparte) y el segundo no escribe; en lo de encima, nada. Algo montado dentro de sus
# directorios (/var/lib/arx/arxlab-sub, /var/log/arx/arxlab-sub) que no montó el propio proceso es como lo de encima:
# se lo quita de delante y escribe en su directorio
within 60 v systemctl is-active -q arx || true
limactl shell "$VM" sudo tee /var/lib/arxlab-e13.py >/dev/null <<'PY'
import json, os, subprocess, sys, time
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
os.environ.setdefault("ARX_LANG", "en")
from arx import config
from arx.export import transports
from arx.modules import recovery, response, safepath, selfprotect
mode, case = sys.argv[1], sys.argv[2]
selfprotect.service_places()
config.enforce_rest()
out = {"own_ns": selfprotect.own_mount_ns()}
tag = f"{case}-{mode}"
os.makedirs("/srv/arxlab-e13", exist_ok=True)
with open("/srv/arxlab-e13/doc.txt", "w") as f:
    f.write("datos %s\n" % tag)
victim = f"/tmp/arxlab-e13-{tag}"
with open(victim, "w") as f:
    f.write("#!/bin/sh\necho lab\n")
os.chmod(victim, 0o755)
sub = "arxlab-sub" if case == "sub" else "arxlab-e13"
lib, log = f"/var/lib/arx/{sub}", f"/var/log/arx/{sub}"
for d in (lib, log):
    os.makedirs(d, mode=0o700, exist_ok=True)
exp = transports.JsonFile(f"{log}/e-{tag}.jsonl")
exp.write([b'{"n": 0}\n'])                       # abierto antes de lo de encima
if case == "over":
    for what, where in (("arxlab-e13-lib", "/var/lib/arx"), ("arxlab-e13-log", "/var/log/arx")):
        subprocess.run(["nsenter", "-t", "1", "-m", "mount", "-t", "tmpfs", "-o", "mode=700", what, where], check=True)
res = {}

def attempt(name, fn):
    try:
        res[name] = fn()
    except Exception as e:  # noqa: BLE001
        res[name] = "%s:%s" % (type(e).__name__, getattr(e, "errno", ""))
attempt("safepath", lambda: safepath.write_file(f"{lib}/s-{tag}.txt", b"x\n", 0o600))
attempt("quarantine", lambda: bool(response.quarantine_file(victim, persistence=True)))
time.sleep(1.1)
name = time.strftime("arx-%Y%m%dT%H%M%S")
attempt("copy", lambda: recovery.copy_version({"root": "/srv/arxlab-e13"}, name)[0] is not None)
attempt("export_open", lambda: exp.write([b'{"n": 1}\n']) or True)
exp2 = transports.JsonFile(f"{log}/e2-{tag}.jsonl")
attempt("export_new", lambda: exp2.write([b'{"n": 2}\n']) or True)
attempt("export_again", lambda: exp2.write([b'{"n": 3}\n']) or True)
out.update(res=res, victim_left=os.path.exists(victim), copy=name)
print(json.dumps(out))
PY
LOOP13L=$(vsh "losetup -j /srv/arxlab/arxlib.img | cut -d: -f1 | head -1")
LOOP13V=$(vsh "losetup -j /srv/arxlab/varlog.img | cut -d: -f1 | head -1")
vsh "mkdir -p /mnt/arxlab-r13l /mnt/arxlab-r13v && mount $LOOP13L /mnt/arxlab-r13l && mount $LOOP13V /mnt/arxlab-r13v"
check "E13: las imágenes de /var/lib/arx y /var/log, montadas también aparte ($LOOP13L, $LOOP13V)" \
  vsh "mountpoint -q /mnt/arxlab-r13l && mountpoint -q /mnt/arxlab-r13v"
e13() { v sh -c "${1:+unshare -m --propagation slave }python3 -I /var/lib/arxlab-e13.py $2 $3" 2>/dev/null | tail -1; }
# lo que hay de Arx en el directorio de verdad (debajo): s-, la copia, las líneas de exportación; y en el vault, lo apartado
real13() { vsh "t=$1; printf 's=%s ' \$(ls /mnt/arxlab-r13l/arxlab-e13/s-\$t.txt 2>/dev/null | wc -l); \
  printf 'copia=%s ' \$(ls -d /mnt/arxlab-r13l/recovery/*/$2 2>/dev/null | wc -l); \
  printf 'e=%s ' \$(cat /mnt/arxlab-r13v/arx/arxlab-e13/e-\$t.jsonl 2>/dev/null | wc -l); \
  printf 'e2=%s' \$(cat /mnt/arxlab-r13v/arx/arxlab-e13/e2-\$t.jsonl 2>/dev/null | wc -l)"; }
on_top13() { vsh "find /var/lib/arx /var/log/arx -xdev -mindepth 1 2>/dev/null | wc -l" | tail -1; }
# sin nada encima, con su propio espacio de montajes
OUT13C=$(e13 ns ns clean); echo "  E13 sin nada encima: $OUT13C"
N13C=$(echo "$OUT13C" | python3 -c 'import json,sys; print(json.load(sys.stdin)["copy"])' 2>/dev/null)
R13C=$(real13 clean-ns "$N13C"); echo "  E13 sin nada encima, debajo: $R13C"
clean13() { echo "$OUT13C" | grep -q '"safepath": true' && echo "$OUT13C" | grep -q '"quarantine": true' && \
            echo "$OUT13C" | grep -q '"copy": true' && echo "$OUT13C" | grep -q '"export_again": true' && \
            [ "$R13C" = "s=1 copia=1 e=2 e2=2" ]; }
check "E13: sin nada encima: safepath, cuarentena, copia y exportación escriben en su sitio" clean13
# con lo de encima montado después de abrir la exportación, con su propio espacio de montajes
OUT13N=$(e13 ns ns over); echo "  E13 con lo de encima, su propio espacio de montajes: $OUT13N"
N13N=$(echo "$OUT13N" | python3 -c 'import json,sys; print(json.load(sys.stdin)["copy"])' 2>/dev/null)
R13N=$(real13 over-ns "$N13N"); T13N=$(on_top13); echo "  E13 debajo: $R13N · en lo de encima: $T13N"
over13() { echo "$OUT13N" | grep -q '"own_ns": true' && echo "$OUT13N" | grep -q '"safepath": true' && \
           echo "$OUT13N" | grep -q '"quarantine": true' && echo "$OUT13N" | grep -q '"copy": true' && \
           [ "$T13N" = 0 ] && case "$R13N" in "s=1 copia=1 e=2 e2="[12]) true;; *) false;; esac; }
check "E13: con lo de encima, se lo quita de delante y escribe debajo; en lo de encima, nada" over13
vsh "umount /var/lib/arx; umount /var/log/arx; true"
# lo mismo desde el espacio de montajes del sistema: no puede quitárselo, no escribe
OUT13H=$(e13 "" host over); echo "  E13 con lo de encima, desde el espacio del sistema: $OUT13H"
N13H=$(echo "$OUT13H" | python3 -c 'import json,sys; print(json.load(sys.stdin)["copy"])' 2>/dev/null)
R13H=$(real13 over-host "$N13H"); T13H=$(on_top13); echo "  E13 debajo: $R13H · en lo de encima: $T13H"
host13() { echo "$OUT13H" | grep -q '"own_ns": false' && ! echo "$OUT13H" | grep -q '"safepath": true' && \
           ! echo "$OUT13H" | grep -q '"copy": true' && [ "$T13H" = 0 ] && \
           case "$R13H" in "s=0 copia=0 e="[01]" e2=0") true;; *) false;; esac; }
check "E13: desde el espacio del sistema, con lo de encima, no escribe ni encima ni en su lugar" host13
vsh "umount /var/lib/arx; umount /var/log/arx; true"
# algo montado dentro de sus directorios por otro
vsh "mkdir -p -m 700 /var/lib/arx/arxlab-sub /var/log/arx/arxlab-sub && \
     mount -t tmpfs -o mode=700 arxlab-e13-sublib /var/lib/arx/arxlab-sub && \
     mount -t tmpfs -o mode=700 arxlab-e13-sublog /var/log/arx/arxlab-sub"
OUT13S=$(e13 ns ns sub); echo "  E13 con algo montado dentro: $OUT13S"
S13=$(vsh "printf 's=%s e=%s e2=%s' \$(ls /mnt/arxlab-r13l/arxlab-sub/s-sub-ns.txt 2>/dev/null | wc -l) \
  \$(cat /mnt/arxlab-r13v/arx/arxlab-sub/e-sub-ns.jsonl 2>/dev/null | wc -l) \
  \$(cat /mnt/arxlab-r13v/arx/arxlab-sub/e2-sub-ns.jsonl 2>/dev/null | wc -l)")
T13S=$(vsh "find /var/lib/arx/arxlab-sub /var/log/arx/arxlab-sub -xdev -mindepth 1 2>/dev/null | wc -l" | tail -1)
echo "  E13 debajo: $S13 · en lo montado dentro: $T13S"
sub13() { echo "$OUT13S" | grep -q '"safepath": true' && echo "$OUT13S" | grep -q '"export_again": true' && \
          [ "$S13" = "s=1 e=2 e2=2" ] && [ "$T13S" = 0 ]; }
check "E13: con algo montado dentro por otro, se lo quita de delante y escribe en su directorio; ahí, nada" sub13
vsh "umount /var/lib/arx/arxlab-sub /var/log/arx/arxlab-sub; rm -rf /var/lib/arx/arxlab-sub /var/log/arx/arxlab-sub; \
     rm -rf /var/lib/arx/arxlab-e13 /var/log/arx/arxlab-e13 /var/lib/arxlab-e13.py /srv/arxlab-e13 /tmp/arxlab-e13-*; \
     umount -l /mnt/arxlab-r13l /mnt/arxlab-r13v; true"

# E8: con el disco en reposo, una cuarentena y una copia de recuperación (el código de Arx, en un proceso de root que
# reposa como el guardián): nada se escribe en /var/lib/arx, tampoco lo que va relativo a un descriptor de directorio
limactl shell "$VM" sudo tee /var/lib/arxlab-e8.py >/dev/null <<'PY'
import json, os, sys
sys.path.insert(0, "/usr/lib/arx/arx.pyz")
os.environ.setdefault("ARX_LANG", "en")
from arx import config
from arx.modules import recovery, response, selfprotect
open("/var/lib/arxlab-e8.start", "w").close()
os.makedirs("/srv/arxlab-data", exist_ok=True)
with open("/srv/arxlab-data/doc.txt", "w") as f:
    f.write("datos\n")
with open("/tmp/arxlab-cuarentena", "w") as f:
    f.write("#!/bin/sh\necho lab\n")
os.chmod("/tmp/arxlab-cuarentena", 0o755)
selfprotect.service_places()
config.enforce_rest()
config.disk_rest(True)
out = {}
try:
    out["quarantine"] = bool(response.quarantine_file("/tmp/arxlab-cuarentena", persistence=True))
except OSError as e:
    out["quarantine"] = "refused: %s" % e.errno
try:
    out["copy"] = recovery.copy_version({"root": "/srv/arxlab-data"}, "v-arxlab")[0]
except OSError as e:
    out["copy"] = "refused: %s" % e.errno
out["victim"] = os.path.exists("/tmp/arxlab-cuarentena")
print(json.dumps(out))
PY
E8OUT=$(v python3 -I /var/lib/arxlab-e8.py 2>&1 | tail -1)
E8NEW=$(vsh "find /var/lib/arx -newer /var/lib/arxlab-e8.start | wc -l")
echo "  E8: $E8OUT · nuevo en /var/lib/arx: $E8NEW"
check "E8: con el disco en reposo, la cuarentena y la copia no escriben nada en /var/lib/arx" test "$E8NEW" = 0
vsh "rm -rf /var/lib/arxlab-e8.py /var/lib/arxlab-e8.start /srv/arxlab-data /tmp/arxlab-cuarentena"

# E2: /var/lib/arx con nofail y un montaje que falla en el arranque: el guardián, el vigía y el gate arrancan igual
vsh "sed -i 's#^/srv/arxlab/arxlib.img /var/lib/arx ext4 loop 0 0#/srv/arxlab/arxlib.img /var/lib/arx ext4 loop,nofail 0 0#' \
  /etc/fstab && mv /srv/arxlab/arxlib.img /srv/arxlab/arxlib.img.away"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
check "E2: el montaje de /var/lib/arx no está" not_mounted /var/lib/arx
check "E2: el guardián, el vigía y el gate arrancan igual" within 120 v systemctl is-active -q arx arx-dnsearly arx-gate
# E2b: ese /var/lib/arx (en el disco raíz), borrado y vuelto a crear con Arx en marcha: el directorio del gate ya no
# existe, y vuelve a arrancar (lo dice); lo que anota llega al directorio de ahora
sleep 20
G2=$(gate_pid)
I2=$(vsh "stat -c %i /var/lib/arx")
# fuera de su ruta primero (Arx sigue escribiendo: un rm -rf en su sitio puede no acabar nunca de vaciarlo), y borrado
RM2=$(vsh "mv /var/lib/arx /var/lib/arx.borrado && rm -rf /var/lib/arx.borrado 2>&1 | tail -2; \
           mkdir -p -m 700 /var/lib/arx 2>&1")
echo "  E2b: /var/lib/arx, inodo $I2 antes y $(vsh "stat -c %i /var/lib/arx") después${RM2:+ · $RM2}"
gate_again() { local g; g=$(gate_pid); [ -n "$g" ] && [ "$g" != 0 ] && [ "$g" != "$G2" ] && v systemctl is-active -q arx-gate; }
check "E2b: /var/lib/arx borrado: el gate vuelve a arrancar (antes, pid $G2)" within 90 gate_again
sleep 5
vsh "dd if=/proc/\$(systemctl show -p MainPID --value arx-gate)/mem of=/dev/null bs=1 count=1 2>/dev/null; true"
gate_writes() { v systemctl is-active -q arx-gate && vsh "grep -qE '\"self_(denied|usual)\"' /var/lib/arx/gate_events.jsonl"; }
check "E2b: y lo que anota el gate llega al directorio vuelto a crear" within 60 gate_writes
vsh "mv /srv/arxlab/arxlib.img.away /srv/arxlab/arxlib.img && \
  sed -i 's#^/srv/arxlab/arxlib.img /var/lib/arx ext4 loop,nofail 0 0#/srv/arxlab/arxlib.img /var/lib/arx ext4 loop 0 0#' /etc/fstab"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
check "E2: con el montaje de vuelta, Arx en marcha sobre él" bash -c "limactl shell $VM sudo mountpoint -q /var/lib/arx && \
  limactl shell $VM sudo systemctl is-active -q arx arx-gate"

# E3: una unidad de montaje rota para /var/log/arx (que nadie pide): Arx arranca igual, y sigue así en D10, donde el
# gate pide los montajes de este arranque y no ese
vsh "printf '[Unit]\nDescription=lab: montaje roto\n[Mount]\nWhat=/dev/disk/by-label/arxlab-no-existe\nWhere=/var/log/arx\nType=ext4\n' \
  > /etc/systemd/system/var-log-arx.mount; systemctl daemon-reload"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
check "E3: con una unidad de montaje rota para /var/log/arx, Arx arranca igual" \
  within 120 v systemctl is-active -q arx arx-dnsearly arx-gate
check "E3: y esa unidad no la pide nadie" unit_stopped var-log-arx.mount

# D9-D11: un reinicio cancelado después de alcanzar shutdown.target (ya no queda ningún trabajo y el gestor sigue en
# «stopping»). Mientras el disco del gate reposa, un intento de leer la memoria del gate (el núcleo lo niega y el gate lo
# anota). Lo lanza una unidad sin dependencias por defecto y deja lo que ve en /var/lib (el disco raíz); /var/lib/arx va
# en un sistema de ficheros propio, y lo que haya quedado escrito en el disco raíz bajo /var/lib/arx desde que empezó el
# caso se mira con un montaje de / sin lo que lleva encima.
#   · D9: entre shutdown.target y final.target, con /var/lib/arx aún montado (el propio caso trabaja dentro de él, y
#     desmontarlo no puede);
#   · D10: después de umount.target (/var/lib/arx ya desmontado): Arx vuelve, systemd lo monta antes y lo apartado se
#     escribe en él;
#   · D11: como D10, pero el montaje no puede volver: el gate no escribe nada en su lugar y lo dice; al volver el
#     montaje, lo escribe todo.
vsh "printf '[Unit]\nDescription=lab: retiene el apagado después de umount.target\nDefaultDependencies=no\nAfter=umount.target\nBefore=final.target\n[Service]\nType=oneshot\nExecStart=/bin/sleep 150\nTimeoutStartSec=200\n' \
  > /etc/systemd/system/arxlab-final.service; systemctl daemon-reload"
# D12: el guardián que volvió, muerto con la ventana abierta (SIGKILL): vuelve por su Restart= y arx-down.service lo
# anota; el montaje sigue fuera 16 min (el temporizador de rearranque ya habría disparado) y otro SIGKILL al final;
# después vuelve el montaje y nada más: el gate devuelve el temporizador
IFS= read -r -d '' D12_POST <<'POST' || true
emerg() { { systemctl list-jobs --no-legend; systemctl list-units --no-legend --state=active emergency.target; } | grep -c emergency; }
K1=$(systemctl show -p MainPID --value arx); TM=$(systemctl is-active arx-revive.timer)
kill -KILL "$K1"; sleep 40
P1=$(systemctl show -p MainPID --value arx); A1=$(systemctl is-active arx)
# sshd otra vez (sin arrastrar nada) y sin auth.log (el apagado paró rsyslog, si lo hay, y el lab aparta el fichero):
# en reposo, el guardián sigue leyendo el diario de sshd
# (lo que escribe sshd al arrancar basta: unos intentos fallidos desde 127.0.0.1 seguidos de las sesiones del lab
# desde la misma IP son, para Arx, una cuenta tomada, y la cierra)
mv /var/log/auth.log /var/log/auth.log.arxlab 2>/dev/null
for i in $(seq 45); do [ -s /run/arx/journal-sshd.cursor ] && break; sleep 2; done
C1=$(cat /run/arx/journal-sshd.cursor 2>/dev/null | cut -c1-40)
systemctl start --job-mode=ignore-requirements ssh.socket 2>/dev/null
systemctl start --job-mode=ignore-requirements ssh.service 2>/dev/null || \
  systemctl start --job-mode=ignore-requirements sshd.service 2>/dev/null
AUTH=$(test -e /var/log/auth.log && echo con-auth.log || echo sin-auth.log)
sleep 70
C2=$(cat /run/arx/journal-sshd.cursor 2>/dev/null | cut -c1-40)
SSHR=$([ -n "$C2" ] && [ "$C2" != "$C1" ] && echo avanza || echo quieto)
sleep 620
K2=$(systemctl show -p MainPID --value arx); kill -KILL "$K2"; sleep 40
P2=$(systemctl show -p MainPID --value arx); A2=$(systemctl is-active arx); TM2=$(systemctl is-active arx-revive.timer)
DOWN=$(journalctl --since "@$T0" -u arx-down --no-pager | grep -cE 'Starting (arx-down|Arx - report)')
EM=$(emerg); ROOT2=$(rootside)
mv "$IMG.away" "$IMG"; systemctl start --no-block var-lib-arx.mount
sleep 90
POST
latecancel() {   # $1: d9 | d10 | d10n | d11 | d12; $2: hasta qué destino se espera antes de cancelar; $3: segundos tras
  # cancelar; $4: segundos de más que dura el caso
  local f="/var/lib/arxlab-$1.txt" pre="" post="" extra=""
  within 60 v systemctl is-active -q arx || true
  sleep 20
  vsh "mkdir -p /etc/systemd/system/final.target.wants; \
    ln -sf /etc/systemd/system/arxlab-final.service /etc/systemd/system/final.target.wants/; systemctl daemon-reload"
  local here=/
  [ "$1" = d9 ] && here=/var/lib/arx
  # la imagen de /var/lib/arx en fstab (la que sea), fuera mientras tanto; al devolverla, sin esperar a nada (--no-block)
  case "$1" in d11|d12) pre="IMG=\$(awk '\$2 == \"/var/lib/arx\" {print \$1}' /etc/fstab); mv \"\$IMG\" \"\$IMG.away\"";; esac
  [ "$1" = d11 ] && post="$(printf '%s\n' 'sleep 5' 'mv "$IMG.away" "$IMG"' 'systemctl start --no-block var-lib-arx.mount' \
      'sleep 15' 'systemctl start --no-block arx.service arx-dnsearly.service' 'sleep 20')"
  [ "$1" = d12 ] && post="$D12_POST"
  [ "$1" = d12 ] && extra='echo "$K1 $TM $P1 $A1 $K2 $P2 $A2 $TM2 $DOWN $EM $ROOT2"; systemctl is-active arx-revive.timer
    echo "$AUTH $SSHR"; test -e /run/arx/journal-sshd.cursor && echo en-run || echo fuera-de-run
    test -s /var/lib/arx/journal-sshd.cursor && echo en-estado || echo sin-estado'
  [ "$1" = d10n ] && extra='systemctl is-active network-online.target; systemctl is-active local-fs.target'
  limactl shell "$VM" sudo tee "/var/lib/arxlab-$1.sh" >/dev/null <<SH
#!/bin/sh
count() { n=\$(grep -c "\$1" /var/lib/arx/gate_events.jsonl 2>/dev/null); echo "\${n:-0}"; }   # una sola cifra, también 0
denied() { count '"self_\(denied\|usual\)"'; }
rootside() { mkdir -p /mnt/arxlab-root && mount --bind / /mnt/arxlab-root && \
  { find /mnt/arxlab-root/var/lib/arx -newer /var/lib/arxlab-$1.start -printf '%TT %p\\n' >> /var/lib/arxlab-$1.root; \
    find /mnt/arxlab-root/var/lib/arx -newer /var/lib/arxlab-$1.start | wc -l; umount /mnt/arxlab-root; }; }
mounted() { mountpoint -q /var/lib/arx && echo montado || echo desmontado; }
P=\$(systemctl show -p MainPID --value arx); G=\$(systemctl show -p MainPID --value arx-gate); C0=\$(denied)
T0=\$(date +%s)
touch /var/lib/arxlab-$1.start
cd $here
systemctl start --no-block reboot.target
for i in \$(seq 240); do [ "\$(systemctl is-active $2)" = active ] && break; sleep 0.5; done
AT="\$(systemctl is-active $2) \$(mounted)"
dd if=/proc/\$G/mem of=/dev/null bs=1 count=1 2>/dev/null
sleep 2
$pre
systemctl cancel
sleep $3
MID="\$(systemctl is-active arx) \$(rootside)"
$post
{ echo "\$AT"; echo "\$P"; systemctl is-active arx; systemctl show -p MainPID --value arx; systemctl is-active arx-dnsearly
  echo "\$G"; systemctl show -p MainPID --value arx-gate; systemctl is-system-running; systemctl is-active shutdown.target
  mounted; rootside; echo "\$C0"; denied; echo "\$MID"
  count '"self_disk_away"'
  { systemctl list-jobs --no-legend; systemctl list-units --no-legend --state=active emergency.target; } | grep -c emergency
  ${extra:-:}; } > $f
sync
SH
  vsh "chmod 755 /var/lib/arxlab-$1.sh; rm -f $f /var/lib/arxlab-$1.root; \
    systemd-run --unit=arxlab-$1 -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-$1.sh" >/dev/null 2>&1
  sleep $(( $3 + 170 + ${4:-0} ))
  limactl stop -f "$VM" >/dev/null 2>&1
  cp "$HOME/.lima/$VM/serialv.log" "$SERIAL_DIR/$1.log" 2>/dev/null
  limactl start "$VM" >/dev/null 2>&1
  within 180 running || true
  LATE9=$(vsh "cat $f 2>/dev/null" | tr '\n' ' ')
  vsh "sort -u /var/lib/arxlab-$1.root 2>/dev/null | grep -v ' /mnt/arxlab-root/var/lib/arx\$' | head -8" | sed 's/^/    en el disco raíz: /'
  vsh "rm -f /etc/systemd/system/final.target.wants/arxlab-final.service; systemctl daemon-reload" || true
}
# lo que deja cada caso: destino y montaje al cancelar; pid del guardián antes; arx, su pid, el vigía; el gate antes y
# después; el sistema; shutdown.target; el montaje; lo nuevo en el disco raíz bajo /var/lib/arx; las negativas anotadas
# antes y después; (D11: arx y lo nuevo en el disco raíz antes de devolver el montaje); avisos de montaje que no vuelve
late_ok() {   # $1: cómo estaba /var/lib/arx al cancelar (montado | desmontado)
  local want=$1
  set -- $LATE9
  [ "$#" -ge 18 ] && [ "${18}" = 0 ] || return 1                # y ningún modo de emergencia
  local at=$1 mnt=$2 p0=$3 arx=$4 p1=$5 dns=$6 g0=$7 g1=$8 sys=$9 shut=${10} m=${11} root=${12} c0=${13} c1=${14}
  [ "$at" = active ] && [ "$mnt" = "$want" ] && [ "$arx" = active ] && [ "$p1" != 0 ] && [ "$p0" != "$p1" ] && \
    [ "$dns" = active ] && [ "$g0" = "$g1" ] && echo "$sys" | grep -qE 'running|degraded' && [ "$shut" = inactive ] && \
    [ "$m" = montado ] && [ "$root" = 0 ] && [ "$c1" -gt "$c0" ]
}
latecancel d9 shutdown.target 90
echo "  D9 (shutdown.target alcanzado, /var/lib/arx montado): $LATE9"
check "D9: Arx vuelve (guardián nuevo, vigía, el mismo gate), el gestor sale de «stopping» y lo apartado se escribe" \
  late_ok montado
latecancel d10 umount.target 90
echo "  D10 (umount.target alcanzado, /var/lib/arx desmontado): $LATE9"
check "D10: Arx vuelve con /var/lib/arx montado otra vez; lo apartado, en él; nada en el disco raíz" late_ok desmontado
# D10n: como D10, con /var/lib/arx como montaje de red (_netdev): el gate lo pide sin arrastrar network-online.target
# (que quiere ese montaje) ni local-fs.target
vsh "sed -i 's#^\(/srv/arxlab/arxlib.img /var/lib/arx ext4 \)loop 0 0#\1loop,_netdev 0 0#' /etc/fstab"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
check "D10n: /var/lib/arx, montaje de red (quiere network-online.target)" \
  vsh "systemctl show -p Wants var-lib-arx.mount | grep -q network-online.target"
# testigo: /var/lib/arx montado, el journal de PID 1 de este arranque leído y no vacío, y las tres unidades activas
check "D10n: al arrancar, montado, sin ciclos de orden y con el gate, el vigía y el guardián en marcha" \
  vsh "mountpoint -q /var/lib/arx && j=\$(journalctl -b 0 _PID=1 --no-pager -q) && [ -n \"\$j\" ] && \
       ! printf '%s\n' \"\$j\" | grep -qi 'ordering cycle' && systemctl is-active -q arx-gate arx-dnsearly arx"
# el vigía arranca antes que la red (y que el montaje): hasta que el gate publica sus directorios, nada en el disco raíz
boot_root_clean() { vsh "mkdir -p /mnt/arxlab-b0 && mount --bind / /mnt/arxlab-b0 && \
  n=\$(find /mnt/arxlab-b0/var/lib/arx -newermt @\$(( \$(date +%s) - \$(cut -d. -f1 /proc/uptime) )) | wc -l); \
  umount /mnt/arxlab-b0; [ \"\$n\" = 0 ]"; }
check "D10n: el vigía, que arranca antes que la red, no escribe nada en el disco raíz bajo /var/lib/arx" boot_root_clean
check "D10n: y escribe en el montaje en cuanto el gate publica sus directorios" \
  within 120 vsh "test \$(stat -c %Y /var/lib/arx/dns_early.json) -gt \$(( \$(date +%s) - \$(cut -d. -f1 /proc/uptime) ))"
# (en este arranque: los de E6, de antes, siguen en el fichero)
covered_this_boot() { vsh "b=\$(( \$(date +%s) - \$(cut -d. -f1 /proc/uptime) )); \
  grep self_place_covered /var/lib/arx/gate_events.jsonl | grep /var/lib/arx | \
  sed -n 's/.*\"at\": *\([0-9]*\).*/\1/p' | awk -v b=\$b '\$1 >= b' | wc -l" | tail -1; }
check "D10n: y nadie lo toma por otro sistema de ficheros montado encima" test "$(covered_this_boot)" = 0
latecancel d10n umount.target 90
echo "  D10n (como D10, con /var/lib/arx de red; al final, network-online.target y local-fs.target): $LATE9"
check "D10n: Arx vuelve con /var/lib/arx montado otra vez; lo apartado, en él; nada en el disco raíz" late_ok desmontado
net_ok() { set -- $LATE9; [ "${19:-}" = inactive ] && [ "${20:-}" = inactive ]; }
check "D10n: sin arrastrar network-online.target ni local-fs.target" net_ok
vsh "sed -i 's#^\(/srv/arxlab/arxlib.img /var/lib/arx ext4 \)loop,_netdev 0 0#\1loop 0 0#' /etc/fstab"
limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; within 180 running || true
# ese apagado, con /var/lib/arx aún de red: se desmonta antes de que se pare el vigía (que no va después de él)
root_since() { vsh "mkdir -p /mnt/arxlab-b1 && mount --bind / /mnt/arxlab-b1 && \
  n=\$(find /mnt/arxlab-b1/var/lib/arx -newer /var/lib/arxlab-$1.start | wc -l); umount /mnt/arxlab-b1; [ \"\$n\" = 0 ]"; }
check "D10n: y en el apagado con /var/lib/arx de red, nada en el disco raíz bajo él" root_since d10n
latecancel d11 umount.target 200
echo "  D11 (como D10, y el montaje no vuelve hasta que el lab lo devuelve): $LATE9"
d11_ok() { set -- $LATE9; [ "$#" -ge 18 ] && [ "${18}" = 0 ] && [ "${2:-}" = desmontado ] && [ "${15:-}" = active ] && [ "${16:-x}" = 0 ] && \
           [ "${12:-x}" = 0 ] && [ "${11:-}" = montado ] && [ "${14:-0}" -gt "${13:-0}" ] && [ "${17:-0}" -ge 1 ] && \
           [ "${4:-}" = active ]; }
check "D11: sin el montaje, el guardián arranca igual y nada va al disco raíz; al volver, lo apartado y el aviso, en él" d11_ok
AWAY_TEXT="is not the directory of this boot (it was unmounted and has not come back)"
check "D11: y el gate lo dice en el diario mientras tanto («${AWAY_TEXT}»)" grep -aq "$AWAY_TEXT" "$SERIAL_DIR/d11.log"
GUARD_AWAY="is not the directory of this boot: it was unmounted and has not come back"
check "D11: y el guardián también («${GUARD_AWAY}»)" grep -aq "$GUARD_AWAY" "$SERIAL_DIR/d11.log"
# D12: como D11, con el temporizador de rearranque instalado y el montaje fuera 16 min; la ventana, abierta con la cuenta
# antes de empezar (así el lab puede matar al guardián)
check "D12: el temporizador de rearranque, instalado y en marcha" v systemctl is-active -q arx-revive.timer
UNL=$(unlock 30)
echo "  D12, la ventana: $UNL"
check "D12: la ventana, abierta con la cuenta" bash -c "echo \"\$1\" | grep -q 'Open for'" _ "$UNL"
latecancel d12 umount.target 90 1080
echo "  D12 (como D11; guardián muerto, su temporizador, pid y estado después ×2, el temporizador al final del tiempo"
echo "       fuera, arx-down, emergencia, disco raíz; el temporizador con el montaje de vuelta): $LATE9"
d12_ok() { set -- $LATE9; [ "$#" -ge 30 ] && [ "${2:-}" = desmontado ] && [ "${18}" = 0 ] && [ "${11:-}" = montado ] && \
           [ "${12:-x}" = 0 ] && [ "${4:-}" = active ] && \
           [ "${20}" = inactive ] && [ "${21}" != "${19}" ] && [ "${21}" != 0 ] && [ "${22}" = active ] && \
           [ "${24}" != "${23}" ] && [ "${24}" != 0 ] && [ "${25}" = active ] && [ "${26}" = inactive ] && \
           [ "${27}" -ge 2 ] && [ "${28}" = 0 ] && [ "${29}" = 0 ] && [ "${30}" = active ]; }
d12_ssh() { set -- $LATE9; [ "${31:-}" = sin-auth.log ] && [ "${32:-}" = avanza ] && [ "${33:-}" = fuera-de-run ] && \
            [ "${34:-}" = en-estado ]; }
check "D12: sin el montaje 16 min, ni el temporizador ni el guardián muerto (arx-down.service) llevan al modo de emergencia; vuelve el guardián, nada va al disco raíz y, con el montaje de vuelta, el temporizador" d12_ok
check "D12: en reposo y sin auth.log, el guardián sigue leyendo el diario de sshd (su cursor, en /run); al volver el disco, el cursor pasa a /var/lib/arx" d12_ssh
acct protect lock >/dev/null 2>&1 || true
vsh "rm -f /etc/systemd/system/arxlab-final.service /etc/systemd/system/var-log-arx.mount; systemctl daemon-reload"

# E4: un soft-reboot que deja /var/lib/arx en otro sistema de ficheros (otra imagen): lo de /run es de antes y ya no vale;
# el gate arranca, y Arx sigue en marcha sobre el de ahora
within 60 v systemctl is-active -q arx || true
vsh "truncate -s 1G /srv/arxlab/arxlib2.img && mkfs.ext4 -q -F /srv/arxlab/arxlib2.img && mkdir -p /mnt/arxlab-c && \
  mount -o loop /srv/arxlab/arxlib2.img /mnt/arxlab-c && { cp -a /var/lib/arx/. /mnt/arxlab-c/ 2>/dev/null; true; } && \
  umount /mnt/arxlab-c && \
  sed -i 's#^/srv/arxlab/arxlib.img /var/lib/arx#/srv/arxlab/arxlib2.img /var/lib/arx#' /etc/fstab && systemctl daemon-reload"
v systemctl --no-block soft-reboot >/dev/null 2>&1
sleep 30
within 240 running || true
check "E4: tras el soft-reboot, /var/lib/arx es la otra imagen" bash -c \
  "limactl shell $VM sudo findmnt -n -o SOURCE /var/lib/arx | grep -q loop && \
   limactl shell $VM sudo losetup -j /srv/arxlab/arxlib2.img | grep -q loop"
check "E4: el gate, el guardián y el vigía, en marcha" within 120 v systemctl is-active -q arx-gate arx arx-dnsearly
no_wait() { ! vsh "journalctl -b --no-pager -u arx-gate | grep -q 'waiting for .* to be mounted again'"; }
check "E4: el gate no espera a la imagen de antes" no_wait

# D8: un apagado de verdad que tarda más de 5 min (una unidad tarda 400 s en pararse): a los 5 min el gate avisa y
# arranca al guardián, que vigila sin retener lo que se va a desmontar: /var/log y /var/lib/arx se desmontan sin «busy»
within 60 v systemctl is-active -q arx || true
sleep 20
vsh "printf '[Unit]\nDescription=lab: tarda 400 s en pararse\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\nExecStop=/bin/sleep 400\nTimeoutStopSec=600\n' \
  > /etc/systemd/system/arxlab-slow.service; systemctl daemon-reload; systemctl start arxlab-slow.service"
v systemctl --no-block poweroff >/dev/null 2>&1
stopped() { limactl list --format '{{.Status}}' "$VM" | grep -q Stopped; }
within 900 stopped || limactl stop -f "$VM" >/dev/null 2>&1
cp "$HOME/.lima/$VM/serialv.log" "$SERIAL_DIR/d8.log" 2>/dev/null
SPAN8=$(console_span "$SERIAL_DIR/d8.log"); TROUBLE8=$(console_trouble "$SERIAL_DIR/d8.log")
echo "  D8: el apagado entero, ${SPAN8} s; en la consola: ${TROUBLE8:-nada colgado ni forzado}"
check "D8: a los 5 min, el aviso de que el apagado no termina" grep -aq "$STUCK_TEXT" "$SERIAL_DIR/d8.log"
d8_unmounted() { console_part "$SERIAL_DIR/d8.log" | grep -aq "Unmounted var-log.mount" && \
                 console_part "$SERIAL_DIR/d8.log" | grep -aq "Unmounted var-lib-arx.mount"; }
check "D8: /var/log y /var/lib/arx, desmontados" d8_unmounted
# testigo: la consola del apagado se copió y trae algo (y arriba se leyó en ella el aviso de los 5 min)
no_trouble8() { [ -s "$SERIAL_DIR/d8.log" ] && [ -z "$TROUBLE8" ]; }
check "D8: sin «busy» ni nada forzado en la consola" no_trouble8
limactl start "$VM" >/dev/null 2>&1
within 180 running || true
vsh "systemctl disable --now arxlab-slow.service >/dev/null 2>&1; rm -f /etc/systemd/system/arxlab-slow.service; systemctl daemon-reload"

limactl stop "$VM" >/dev/null 2>&1
echo
if [ "$FAILED" -eq 0 ]; then echo "LAB APAGADO: OK"; else echo "LAB APAGADO: FALLOS"; fi
exit "$FAILED"
