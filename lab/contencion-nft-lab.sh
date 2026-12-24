#!/usr/bin/env bash
# 0.1.2 · contención-identidad · lab de kernel real (revisión, bloque 8): lo que las pruebas unitarias solo simulan.
#
#   · el set de escaneo (scan_block4/6) con sus reglas de verdad: corta lo NUEVO que llega de esa IP (TCP y UDP), pero
#     no las conexiones ya abiertas, ni las respuestas a lo que inicia este servidor, ni un flujo que conntrack recoge
#     a mitad de camino tras un `conntrack -F` (nf_conntrack_tcp_loose);
#   · _nft_replace: cambiar el plazo de un elemento en UNA transacción (añadir, quitar, volver a añadir) en sets con
#     timeout de una dirección y de una concatenación (c2_out4), y que el plazo nuevo se vea en el kernel;
#   · renew_native y _nft_put de Arx, y las reglas de tarpit con `ct state new`;
#   · (verificación de la 3.ª ronda) IPv6 con scan_block6: el descubrimiento de vecinos y los anuncios de router (RA)
#     pasan aunque su origen esté en el set, y lo TCP nuevo se corta; los errores ICMP de los flujos propios pasan
#     (puerto inalcanzable y PMTU: «fragmentation needed» de un router que está en el set); la cadena forward corta lo
#     nuevo que atraviesa el host desde esa IP y deja pasar las respuestas a lo que se inicia desde dentro.
#
# Como root, en una VM, un contenedor `--privileged` o un servidor de pruebas DESECHABLE (crea tres espacios de red,
# activa el reenvío y rehace la tabla inet arx). Se niega a correr si Arx está en marcha (arx.service, un cgroup
# arx*.service o un `arx guard` a mano) o si la tabla inet arx tiene elementos (bloqueos de verdad).
#   sudo bash lab/contencion-nft-lab.sh /ruta/al/repo
# Necesita: nftables, iproute2, conntrack (conntrack-tools), procps (sysctl), python3 y timeout.
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
HELPER="$(cd "$(dirname "$0")" && pwd)/contencion-nft-lab.py"
PASS=0
FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
ko() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else ko "$what"; fi; }

# SEGURIDAD: este lab borra y rehace la tabla inet arx. Nunca en un servidor con Arx funcionando de verdad: ni como
# arx.service, ni con otro nombre de unidad (cualquier proceso en un cgroup arx*.service), ni lanzado a mano
# (`arx guard`; verificación final I), ni si la tabla tiene bloqueos.
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet arx.service 2>/dev/null; then
  echo "ABORTO: arx.service está activo en esta máquina y este lab borra su tabla de nftables"; exit 3
fi
if pgrep -f "arx guard" >/dev/null 2>&1; then
  echo "ABORTO: hay un «arx guard» corriendo (a mano o con otro nombre de unidad) y este lab borra su tabla"; exit 3
fi
if grep -qs '/arx[^/]*\.service' /proc/[0-9]*/cgroup 2>/dev/null; then
  echo "ABORTO: hay procesos en un cgroup arx*.service (Arx con otro nombre de unidad) y este lab borra su tabla"; exit 3
fi
[ "$(id -u)" = 0 ] || { echo "hace falta root"; exit 2; }
if nft list table inet arx 2>/dev/null | grep -q "elements = {"; then
  echo "ABORTO: la tabla inet arx tiene elementos (bloqueos de verdad) y este lab la borra"; exit 3
fi
echo "kernel $(uname -r) · $(nft --version 2>/dev/null)"
export ARX_LANG=es ARX_STATE_DIR="$(mktemp -d)" ARX_CONFIG_DIR="$(mktemp -d)" PYTHONPATH="$REPO/src"

# ── los espacios de red ────────────────────────────────────────────────────────────────────────────────────────
#   arxlab   (el «atacante»): arxv1 10.200.0.2, fd00:200::2 ↔ arxv0 10.200.0.1, fd00:200::1 (host)
#            y además router hacia arxlab3 (10.201.0.0/24, enlace de MTU 1280): para el PMTU
#   arxlab2  (detrás del host, para la cadena forward): arxv3 10.202.0.2 ↔ arxv2 10.202.0.1 (host)
#   arxlab3  (detrás del «atacante»): arxv5 10.201.0.2 ↔ arxv4 10.201.0.1 (arxlab)
NS=arxlab NS2=arxlab2 NS3=arxlab3
FWD_OLD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
cleanup() {
  pkill -f "contencion-nft-lab.py serve" 2>/dev/null
  for n in "$NS" "$NS2" "$NS3"; do ip netns del "$n" 2>/dev/null; done
  ip link del arxv0 2>/dev/null
  ip link del arxv2 2>/dev/null
  nft delete table inet arx 2>/dev/null
  sysctl -qw net.ipv4.ip_forward="$FWD_OLD" 2>/dev/null
}
trap cleanup EXIT
cleanup
v6on() { sysctl -qw "net.ipv6.conf.$1.disable_ipv6=0" 2>/dev/null; }
for n in "$NS" "$NS2" "$NS3"; do
  ip netns add "$n"
  ip -n "$n" link set lo up
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 2>/dev/null
done
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 2>/dev/null
ip link add arxv0 type veth peer name arxv1
ip link set arxv1 netns "$NS"
ip link add arxv2 type veth peer name arxv3
ip link set arxv3 netns "$NS2"
ip -n "$NS" link add arxv4 type veth peer name arxv5
ip -n "$NS" link set arxv5 netns "$NS3"
v6on arxv0; v6on arxv2
# el host acepta RA en arxv0 aunque reenvíe (accept_ra=2) y se autoconfigura con su prefijo
sysctl -qw net.ipv6.conf.arxv0.accept_ra=2 net.ipv6.conf.arxv0.autoconf=1 2>/dev/null
ip netns exec "$NS" sysctl -qw net.ipv6.conf.arxv1.disable_ipv6=0 net.ipv4.ip_forward=1 2>/dev/null
ip addr add 10.200.0.1/24 dev arxv0 && ip -6 addr add fd00:200::1/64 dev arxv0 nodad && ip link set arxv0 up
ip addr add 10.202.0.1/24 dev arxv2 && ip link set arxv2 up
ip -n "$NS" addr add 10.200.0.2/24 dev arxv1 && ip -n "$NS" -6 addr add fd00:200::2/64 dev arxv1 nodad
ip -n "$NS" link set arxv1 up
ip -n "$NS" addr add 10.201.0.1/24 dev arxv4 && ip -n "$NS" link set arxv4 mtu 1280 up
ip -n "$NS" route add default via 10.200.0.1
ip -n "$NS2" addr add 10.202.0.2/24 dev arxv3 && ip -n "$NS2" link set arxv3 up
ip -n "$NS2" route add default via 10.202.0.1
ip -n "$NS3" addr add 10.201.0.2/24 dev arxv5 && ip -n "$NS3" link set arxv5 mtu 1280 up
ip -n "$NS3" route add default via 10.201.0.1
ip route add 10.201.0.0/24 via 10.200.0.2
sysctl -qw net.ipv4.ip_forward=1
sleep 2   # la dirección de enlace local de arxv1 (su DAD)
NS_LL=$(ip -n "$NS" -6 addr show dev arxv1 scope link | awk '/inet6/{print $2}' | cut -d/ -f1 | head -1)
echo "dirección de enlace local del «atacante»: ${NS_LL:-(ninguna)}"

python3 "$HELPER" setup || { echo "no se pudo montar la tabla de Arx"; exit 1; }
check "las reglas del set de escaneo están en input y forward, con SYN y ct state new" \
  bash -c 'nft list chain inet arx input | grep -qE "ip saddr @scan_block4 .*ct original proto-dst != @pub_ports tcp flags & \(syn \| ack\) == syn ct state new drop" &&
           nft list chain inet arx forward | grep -q "@scan_block4"'

python3 "$HELPER" serve-host &
ip netns exec "$NS" python3 "$HELPER" serve-ns &
ip netns exec "$NS2" python3 "$HELPER" serve-ns2 &
ip netns exec "$NS3" python3 "$HELPER" serve-ns3 &
sleep 1
rm -f /tmp/arxlab-ready /tmp/arxlab-blocked /tmp/arxlab-flushed
ip netns exec "$NS" python3 "$HELPER" established > /tmp/arxlab-est.out 2>&1 &
EST=$!
for _ in $(seq 30); do [ -e /tmp/arxlab-ready ] && break; sleep 0.1; done

python3 "$HELPER" block
check "la IP está en scan_block4 con su plazo" bash -c 'nft list set inet arx scan_block4 | grep -q "10.200.0.2 timeout 1h1m"'
# la conexión abierta habla DESPUÉS de que la IP esté en el set (importar Arx puede tardar segundos: sin esta señal,
# lo «abierto» podía hablar antes del bloqueo y la comprobación no probaba nada)
touch /tmp/arxlab-blocked
sleep 1.5
conntrack -F >/dev/null 2>&1 && echo "(conntrack vaciado: el flujo abierto se recoge a mitad de camino)"
touch /tmp/arxlab-flushed
wait "$EST"
cat /tmp/arxlab-est.out
check "una conexión ya abierta desde esa IP sigue" grep -qx ESTABLISHED_OK /tmp/arxlab-est.out
check "y sigue tras vaciar conntrack (sin SYN no se corta)" grep -qx PICKUP_OK /tmp/arxlab-est.out
# testigo: el ayudante corrió en el espacio de nombres y dice CUT (3): la red la cortó, no un fallo cualquiera
check "una conexión NUEVA desde esa IP se corta" bash -c "ip netns exec $NS timeout 5 python3 $HELPER new-tcp 2>/dev/null; [ \$? = 3 ]"
check "lo que inicia el host hacia esa IP funciona (sus respuestas pasan)" python3 "$HELPER" host-to-ns
check "una respuesta UDP a una pregunta del host pasa" python3 "$HELPER" udp-ask
python3 "$HELPER" udp-wait & WAITER=$!
sleep 0.5
ip netns exec "$NS" python3 "$HELPER" udp-send
check "un UDP no pedido desde esa IP se corta" wait "$WAITER"

check "_nft_replace cambia el plazo de una dirección y de una concatenación (1 h → 7 días)" python3 "$HELPER" replace
check "  …y se ve en el kernel" bash -c 'nft list set inet arx block_ipv4 | grep -q "198.51.100.7 timeout 7d" &&
                                     nft list set inet arx c2_out4 | grep -q "198.51.100.8 . 443 timeout 7d"'
check "renew_native renueva lo que sigue sin plazo para Arx" python3 "$HELPER" renew
check "las reglas de tarpit llevan ct state new" python3 "$HELPER" tarpit

# ── errores ICMP de los flujos propios (el «atacante» sigue en scan_block4) ────────────────────────────────────────
check "un «puerto inalcanzable» de esa IP a un UDP del host pasa (ICMP related)" python3 "$HELPER" icmp-unreach
check "un «fragmentation needed» de esa IP (router hacia 10.201.0.0/24, MTU 1280) llega: el PMTU baja" \
  python3 "$HELPER" pmtu
check "el ping que inicia el host a esa IP vuelve" python3 "$HELPER" ping4

# ── la cadena forward: lo que atraviesa el host ────────────────────────────────────────────────────────────────
check "una conexión NUEVA desde esa IP hacia la red de detrás del host se corta en forward" \
  bash -c "ip netns exec $NS timeout 5 python3 $HELPER fwd-new 2>/dev/null; [ \$? = 3 ]"   # testigo: CUT del ayudante
check "lo que inicia la red de detrás del host hacia esa IP funciona (sus respuestas cruzan)" \
  ip netns exec "$NS2" python3 "$HELPER" fwd-reply

# ── IPv6 con scan_block6 ────────────────────────────────────────────────────────────────────────────────────────
python3 "$HELPER" block6 "$NS_LL"
check "las dos direcciones del «atacante» (global y de enlace) están en scan_block6" \
  bash -c "nft list set inet arx scan_block6 | grep -q 'fd00:200::2' && nft list set inet arx scan_block6 | grep -q '${NS_LL:-x}'"
ip -6 neigh flush dev arxv0 2>/dev/null
ip -n "$NS" -6 neigh flush dev arxv1 2>/dev/null
check "una conexión TCP NUEVA por IPv6 desde esa IP se corta" \
  bash -c "ip netns exec $NS timeout 5 python3 $HELPER new-tcp6 2>/dev/null; [ \$? = 3 ]"   # testigo: CUT del ayudante
check "el descubrimiento de vecinos pasa: el «atacante» resolvió la MAC del host (NS/NA no van por conntrack)" \
  bash -c "ip -n $NS -6 neigh show fd00:200::1 dev arxv1 | grep -Eq 'REACHABLE|STALE|DELAY|PROBE'"
check "lo que inicia el host por IPv6 hacia esa IP funciona" python3 "$HELPER" host-to-ns6
check "un «puerto inalcanzable» ICMPv6 de esa IP a un UDP del host pasa" python3 "$HELPER" icmp-unreach6
ip netns exec "$NS" python3 "$HELPER" ra-send arxv1
sleep 1
check "un anuncio de router desde su dirección de enlace (en el set) llega: el host toma el prefijo fd00:300::/64" \
  bash -c "ip -6 addr show dev arxv0 | grep -q 'fd00:300:' || ip -6 route show dev arxv0 | grep -q 'fd00:300::/64'"

echo
echo "── $PASS pasan, $FAIL fallan · kernel $(uname -r)"
[ "$FAIL" = 0 ]
