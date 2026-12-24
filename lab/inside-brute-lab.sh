#!/usr/bin/env bash
# Lab de la fuerza bruta DESDE DENTRO (una intrusión real): un bot que ya corre en una cuenta normal prueba
# contraseñas contra el SSH del propio servidor (su IP privada) y entra en una cuenta de sistema con shell (backup).
# Lo que mide, con Arx ya instalado como servicio:
#   · la ráfaga se atribuye al PROCESO (attack_tool brute, crítico), no se «protege» la IP propia sin hacer nada;
#   · la cuenta del bot queda contenida (bloqueada, sus procesos terminados);
#   · la cuenta adivinada (de sistema, con shell) queda con la contraseña cerrada y su cron sigue;
#   · las redes que atacan desde 3 direcciones se bloquean enteras (set block_net4) y se levantan con su reversión.
#   sudo bash lab/inside-brute-lab.sh
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
PASS=0; FAIL=0
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
step() { printf '\n▸ %s\n' "$1"; }
within() { local t=$1; shift; local end=$((SECONDS + t)); while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 1; done; return 1; }
BOT=labbot; SVC=labbk; PW='Hidro2026!'
IP=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
PY="env PYTHONPATH=/usr/lib/arx/arx.pyz $(for p in python3.14 python3.13 python3.12 python3.11 python3.10 python3; do command -v $p && break; done)"
DROPIN=/etc/ssh/sshd_config.d/00-arx-lab-inside.conf
SINCE=$(date -u +%Y-%m-%dT%H:%M:%S)

cleanup() {
    pkill -u "$BOT" 2>/dev/null; pkill -CONT -u "$BOT" 2>/dev/null; pkill -9 -u "$BOT" 2>/dev/null
    arx unlock "$BOT" >/dev/null 2>&1 <<< "" ; arx unlock "$SVC" >/dev/null 2>&1 <<< ""
    userdel -r "$BOT" 2>/dev/null; userdel -r "$SVC" 2>/dev/null
    rm -f "$DROPIN" /etc/cron.d/arx-lab-inside /root/.ssh/arx-lab-bot /root/.ssh/arx-lab-bot.pub; systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
    nft delete element inet arx block_net4 '{ 1.2.3.0/24 }' 2>/dev/null
}
trap cleanup EXIT

step "preparación: cuenta del bot, cuenta de sistema con shell y contraseña, SSH con contraseña solo desde aquí"
command -v sshpass >/dev/null || { apt-get install -y -qq sshpass >/dev/null 2>&1 || dnf -y -q install sshpass >/dev/null 2>&1; }
useradd -m -s /bin/bash "$BOT" 2>/dev/null
useradd -r -m -d /var/lib/$SVC -s /bin/bash "$SVC" 2>/dev/null
echo "$SVC:$PW" | chpasswd
echo "* * * * * $SVC true" > /etc/cron.d/arx-lab-inside
{   # OpenSSH ≥ 9.8 castiga al origen que falla (PerSourcePenalties): aquí el origen es el propio servidor
    sshd -T 2>/dev/null | grep -qi '^persourcepenalties' && echo "PerSourcePenalties no"
    printf 'Match Address 127.0.0.1,%s\n    PasswordAuthentication yes\n    KbdInteractiveAuthentication yes\n' "$IP"
} > "$DROPIN"
# la sesión del bot: una entrada SSH de verdad (su loginuid es el suyo, como el cron de la cuenta asaltada)
mkdir -p /home/$BOT/.ssh /root/.ssh && rm -f /root/.ssh/arx-lab-bot*
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/arx-lab-bot && cp /root/.ssh/arx-lab-bot.pub /home/$BOT/.ssh/authorized_keys
chown -R $BOT: /home/$BOT/.ssh && chmod 700 /home/$BOT/.ssh && chmod 600 /home/$BOT/.ssh/authorized_keys
systemctl reload ssh 2>/dev/null || systemctl reload sshd
sleep 2
command -v sshpass >/dev/null && pass "sshpass, $SVC (uid $(id -u $SVC), /bin/bash) y $BOT listos" || fail "sin sshpass"

# una ráfaga anterior desde esta misma IP (otra pasada del lab) ya avisó en su ventana de 10 min: se empieza limpio
systemctl stop arx; $PY - <<PYW
from arx import config
from arx.modules import sensors
w = config.read_json(sensors._window_path("auth"), {}) or {}
config.write_json(sensors._window_path("auth"), {k: v for k, v in w.items() if k not in ("$IP", "127.0.0.1")})
# y el freno de contenciones por hora: cada pasada del lab contiene dos cuentas
from arx.modules import intrusion
d = intrusion.load(); d["contained"] = []
d["actors"] = {k: v for k, v in d["actors"].items() if k not in ("$BOT", "$SVC")}
config.write_json(intrusion._path(), d)
PYW
systemctl start arx; sleep 8

INC0=$(wc -l < /var/lib/arx/incidents.jsonl 2>/dev/null || echo 0)
inc() { tail -n +"$((INC0 + 1))" /var/lib/arx/incidents.jsonl 2>/dev/null | grep -qE "$1"; }
step "el bot, como $BOT, prueba contraseñas contra $IP:22 (root y $SVC) y acierta la de $SVC"
cat > /home/$BOT/.b.sh <<EOF
#!/bin/bash
for i in \$(seq 1 30); do   # una conexión cada medio segundo: sin pasar del MaxStartups de sshd
  u=root; [ \$((i % 2)) = 0 ] && u=$SVC
  sshpass -p "x\$i" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 \$u@$IP true 2>/dev/null &
  sleep 0.5
  if [ \$i = 7 ]; then   # la buena, hasta que entre (MaxStartups descarta conexiones con la ráfaga en curso)
    for _ in 1 2 3 4 5 6; do sshpass -p '$PW' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o ConnectTimeout=5 $SVC@$IP 'nohup sleep 300 >/dev/null 2>&1 &' \
        2>/dev/null && break; sleep 1; done
  fi
done
wait
EOF
chown $BOT /home/$BOT/.b.sh; chmod +x /home/$BOT/.b.sh
ssh -i /root/.ssh/arx-lab-bot -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
    "$BOT@$IP" "nohup /home/$BOT/.b.sh >/dev/null 2>&1 &" </dev/null
within 90 inc "SSH de este mismo servidor desde dentro|this server's own SSH from inside" \
    && pass "la ráfaga se atribuye al proceso (fuerza bruta desde dentro, crítico)" \
    || fail "sin aviso de fuerza bruta desde dentro"
within 60 inc "(intrusión confirmada en la cuenta|intrusion confirmed on account) $BOT\b" \
    && pass "la cuenta del bot, contenida" || fail "la cuenta del bot no se contuvo"
locked_bot() { LC_ALL=C chage -l $BOT 2>/dev/null | grep -i 'account expires' | grep -q 1970; }
within 30 locked_bot && pass "$BOT bloqueada" || fail "$BOT sigue abierta"
# testigo: la cuenta del bot existe (pgrep de una cuenta que no hay sale con 2)
within 20 bash -c "id $BOT >/dev/null && ! pgrep -u $BOT -f '\.b\.sh|sshpass' >/dev/null" && pass "los procesos del bot, terminados" \
    || fail "procesos del bot vivos: $(pgrep -u $BOT -fa . | head -3 | tr '\n' ' ')"
within 60 bash -c "passwd -S $SVC | grep -q ' L '" && pass "$SVC (sistema, con shell): contraseña cerrada" \
    || fail "$SVC sigue con la contraseña abierta ($(passwd -S $SVC))"
[ "$(LC_ALL=C chage -l $SVC | grep -i 'account expires' | grep -c never)" = 1 ] && pass "$SVC: la cuenta no caduca (su cron sigue)" \
    || fail "$SVC caducada: su cron dejaría de correr"

step "una red que ataca desde 3 direcciones se bloquea entera (y se levanta)"
$PY - <<'EOF'
from datetime import datetime, timezone
from arx.modules import response
now = datetime.now(timezone.utc)
t = now.timestamp()
st = {"ip": {f"1.2.3.{i}": {"n": 1, "last": t} for i in (4, 5, 6)}, "net": {}}
print("   ", response._net_offender("1.2.3.6", now, {}, st))
EOF
nft list set inet arx block_net4 2>/dev/null | grep -q "1.2.3.0/24" && pass "1.2.3.0/24 en block_net4" \
    || fail "la red no está en el kernel"
nft list chain inet arx input | grep -q "@block_net4" && pass "con su regla en input" || fail "sin regla"
$PY - <<'EOF'
from arx.modules import response
b = [x for x in response._load_blocks() if (x.get("revert") or {}).get("net") == "1.2.3.0/24"]
print("   ", response.unblock(b[0]["fp"][:12], by="lab") if b else "sin registro")
EOF
nft list set inet arx block_net4 2>/dev/null | grep -q "1.2.3.0/24" && fail "sigue en el kernel tras levantarla" \
    || pass "levantada con su reversión"

printf '\n%d pasan · %d fallan\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
