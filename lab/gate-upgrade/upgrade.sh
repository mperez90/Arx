#!/bin/bash
# Dentro de la VM, como root: N veces, Arx v0.1.1.1 de la release (con su gate y la autoprotección) → el paquete de
# este árbol, con aperturas retenidas a la vez (sudo lee /etc/sudoers, cat /etc/shadow) y OTRO producto con grupo de
# permiso que contesta a los 3 s (other-product.py), con quien lo espera sin parar: el auxiliar nunca debe matar a
# este. Lo llama lab/gate-upgrade-lab.sh; todo corre aquí dentro para poder deshacer un cuelgue sin sudo.
#   upgrade.sh OLD.deb NEW.deb N PROTECT(1/0…: una por vuelta, p. ej. «1 1 1 0»)
set -u
OLD=$1; NEW=$2; N=$3; shift 3
PROTECTS=("$@")
DIR=$(cd "$(dirname "$0")" && pwd)
ACCT=labadmin
KEY="una clave larga del laboratorio"
OK=0; BAD=0
LOOPS=${ARX_UPGRADE_LOOPS:-1}   # bucles de cada clase a la vez (más: más veces se queda retenido el gate viejo)
say() { echo "  $*"; }

clean_slate() {
    if [ -e /etc/systemd/system/arx.service.d/50-arx-protect.conf ] && command -v arx >/dev/null; then
        bash "$DIR/acct.sh" protect off >/dev/null 2>&1
    fi
    systemctl disable --now arx arx-gate arx-firewall >/dev/null 2>&1
    pkill -9 -f "[a]rx.pyz" 2>/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /etc/arx /var/lib/arx /etc/ld.so.preload /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
        /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf \
        /etc/systemd/system/arx.service.d /run/arx /usr/lib/arx
    nft delete table inet arx 2>/dev/null; systemctl daemon-reload; systemctl reset-failed >/dev/null 2>&1
    # 0.1.2: quitar Arx con cuentas pide un permiso; sin /etc/arx ya no hay cuentas y el purge pasa
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /usr/lib/arx
}

# las tareas que esperan un permiso de fanotify (para el diagnóstico y para deshacer un cuelgue)
waiters() {
    for t in /proc/[0-9]*/task/[0-9]*; do
        [ "$(awk '{print $3}' "$t/stat" 2>/dev/null)" = D ] || continue
        grep -qs fanotify "$t/stack" && echo "${t#/proc/}"
    done
}

for i in $(seq "$N"); do
    P=${PROTECTS[$(( (i - 1) % ${#PROTECTS[@]} ))]:-1}
    echo "── vuelta $i (autoprotección: $([ "$P" = 1 ] && echo on || echo off))"
    clean_slate
    if ! DEBIAN_FRONTEND=noninteractive dpkg -i "$OLD" >/tmp/arxlab-up-old.log 2>&1; then
        say "✗ no se instaló la release anterior"; tail -3 /tmp/arxlab-up-old.log; BAD=$((BAD + 1)); continue
    fi
    ( umask 077; printf '{"lang": "en", "admin_name": "%s", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block"}\n' \
        "$ACCT" "$KEY" > /root/answers.json )
    arx setup --answers /root/answers.json >/dev/null 2>&1; rm -f /root/answers.json
    arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1
    arx canaries plant >/dev/null 2>&1
    arx service install --enforce >/dev/null 2>&1
    bash "$DIR/acct.sh" gate on >/dev/null 2>&1
    sleep 3
    [ "$P" = 1 ] && arx protect on >/dev/null 2>&1
    sleep 5
    OLDV=$(dpkg-query -W -f '${Version}' arx); GATE=$(systemctl show -p MainPID --value arx-gate)
    say "antes: arx $OLDV · arx $(systemctl is-active arx) · arx-gate $(systemctl is-active arx-gate) (pid $GATE)" \
        "· $(arx protect 2>/dev/null | grep -m1 kernel | sed 's/^ *//')"
    # otro producto con grupo de permiso, y quien le espera (nada de esto es del gate: nadie debe matarlo)
    OTHER=/var/tmp/arxlab-up/other-product.dat; echo x > "$OTHER"; rm -f /var/tmp/arxlab-up/other-killed
    python3 "$DIR/other-product.py" "$OTHER" 3 >/dev/null 2>&1 & PROD=$!
    sleep 1
    L3=""
    for _ in $(seq "$LOOPS"); do
        ( while :; do cat "$OTHER" >/dev/null 2>&1; rc=$?; [ "$rc" = 0 ] || echo "$rc" >> /var/tmp/arxlab-up/other-killed
          done ) 2>/dev/null & L3="$L3 $!"
    done
    # aperturas retenidas por el gate mientras se actualiza
    # (su salida de errores, fuera: el «Killed» de un sudo que el auxiliar mató lo cuenta su registro)
    L1=""; L2=""
    for _ in $(seq "$LOOPS"); do
        ( while :; do sudo -n -l -U root >/dev/null 2>&1; done ) 2>/dev/null & L1="$L1 $!"
        ( while :; do cat /etc/shadow >/dev/null 2>&1; sleep 0.005; done ) 2>/dev/null & L2="$L2 $!"
    done
    T0=$(date +%s.%N)
    DEBIAN_FRONTEND=noninteractive timeout 400 dpkg -i "$NEW" >/tmp/arxlab-up-new.log 2>&1 &
    DP=$!
    since=""; hung=""; seen=""
    for _ in $(seq 3000); do
        kill -0 "$DP" 2>/dev/null || break
        if [ -n "$GATE" ] && [ "$GATE" != 0 ] && grep -qs fsnotify_destroy_group /proc/"$GATE"/task/*/stack; then
            since=${since:-$(date +%s.%N)}; seen=1   # el gate viejo, retenido: lo que el auxiliar tiene que deshacer
            # más de 20 s ahí: el arreglo no lo deshizo; se anota y se deshace aquí para seguir
            if [ -z "$hung" ] && python3 -c "import sys,time; sys.exit(0 if time.time() - $since > 20 else 1)"; then
                hung=1
                say "✗ el gate viejo sigue en fsnotify_destroy_group a los 20 s; quien espera:"
                for w in $(waiters); do say "    $w $(tr '\0' ' ' < /proc/${w%%/*}/cmdline | cut -c1-80)"; done
                kill -9 $L1 $L2 2>/dev/null
                for w in $(waiters); do kill -9 "${w%%/*}" 2>/dev/null; done
            fi
        else
            since=""
        fi
        sleep 0.1
    done
    wait "$DP"; RC=$?
    D=$(python3 -c "import time; print(round(time.time() - $T0, 1))")
    kill -9 $L1 $L2 $L3 2>/dev/null; wait $L1 $L2 $L3 2>/dev/null
    kill -9 $PROD 2>/dev/null; wait $PROD 2>/dev/null
    OK3=$([ -s /var/tmp/arxlab-up/other-killed ] && echo "NO ($(sort -u /var/tmp/arxlab-up/other-killed | tr '\n' ' '))" \
          || echo sí)
    sleep 8
    NEWV=$(dpkg-query -W -f '${Version}' arx)
    LEFT=$(waiters | wc -l)
    REC=$(tail -n 1 /var/lib/arx/gate-upgrade.jsonl 2>/dev/null)
    say "dpkg -i: rc=$RC en ${D}s · arx $NEWV · arx $(systemctl is-active arx) · arx-gate $(systemctl is-active arx-gate)" \
        "· esperando fanotify: $LEFT"
    say "auxiliar: ${REC:-(sin registro)}"
    say "quien esperaba al otro producto terminó siempre bien: $OK3"
    KILLED=$(grep '"killed_waiter"' /var/lib/arx/gate-upgrade.jsonl 2>/dev/null | python3 -c "import json, sys
print(', '.join(sorted({json.loads(l)['comm'] for l in sys.stdin})))")
    [ -n "$KILLED" ] && say "matados por el auxiliar (esperaban al gate viejo): $KILLED"
    if [ -n "$seen" ]; then
        if grep -q '"killed": [1-9]' <<<"$REC"; then
            say "(el gate viejo se quedó en fsnotify_destroy_group con alguien esperando: sin el auxiliar, ahí seguía)"
        else
            say "(el gate viejo pasó por fsnotify_destroy_group y salió solo)"
        fi
    fi
    if [ "$RC" = 0 ] && [ -z "$hung" ] && [ "$NEWV" != "$OLDV" ] && [ "$LEFT" = 0 ] && systemctl is-active -q arx-gate \
            && systemctl is-active -q arx && grep -q '"exited": true' <<<"$REC" && [ "$OK3" = sí ] \
            && timeout 20 sudo -n true; then
        say "✓ vuelta $i limpia"; OK=$((OK + 1))
    else
        say "✗ vuelta $i"; tail -5 /tmp/arxlab-up-new.log | sed 's/^/      /'; BAD=$((BAD + 1))
    fi
done
clean_slate
echo "RESULTADO upgrade: $OK/$N actualizaciones limpias"
[ "$BAD" = 0 ]
