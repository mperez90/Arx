#!/usr/bin/env bash
# 0.1.2 · contención-identidad · lab de kernel real (revisión, bloque 8): lo que las pruebas unitarias solo simulan.
#
#   · el set de escaneo (scan_block4/6) con sus reglas de verdad: corta lo NUEVO que llega de esa IP (TCP y UDP), pero
#     no las conexiones ya abiertas, ni las respuestas a lo que inicia este servidor, ni un flujo que conntrack recoge
#     a mitad de camino tras un `conntrack -F` (nf_conntrack_tcp_loose);
#   · _nft_replace: cambiar el plazo de un elemento en UNA transacción (añadir, quitar, volver a añadir) en sets con
#     timeout de una dirección y de una concatenación (c2_out4), y que el plazo nuevo se vea en el kernel;
#   · renew_native y _nft_put de Arx, y las reglas de tarpit con `ct state new`.
#
# Como root, en una VM o un servidor de pruebas DESECHABLE (crea un espacio de red y rehace la tabla inet arx):
#   sudo bash lab/contencion-nft-lab.sh /ruta/al/repo
# Necesita: nftables, iproute2, conntrack (conntrack-tools), python3 y timeout.
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
HELPER="$(cd "$(dirname "$0")" && pwd)/contencion-nft-lab.py"
PASS=0
FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
ko() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else ko "$what"; fi; }

[ "$(id -u)" = 0 ] || { echo "hace falta root"; exit 2; }
echo "kernel $(uname -r) · $(nft --version 2>/dev/null)"
export ARX_LANG=es ARX_STATE_DIR="$(mktemp -d)" ARX_CONFIG_DIR="$(mktemp -d)" PYTHONPATH="$REPO/src"

# ── el espacio de red del «atacante»: veth 10.200.0.1 (host) ↔ 10.200.0.2 (ns) ─────────────────────────────────
NS=arxlab
cleanup() {
  pkill -f "contencion-nft-lab.py serve" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del arxv0 2>/dev/null
  nft delete table inet arx 2>/dev/null
}
trap cleanup EXIT
cleanup
ip netns add "$NS"
ip link add arxv0 type veth peer name arxv1
ip link set arxv1 netns "$NS"
ip addr add 10.200.0.1/24 dev arxv0 && ip link set arxv0 up
ip -n "$NS" addr add 10.200.0.2/24 dev arxv1 && ip -n "$NS" link set arxv1 up && ip -n "$NS" link set lo up

python3 "$HELPER" setup || { echo "no se pudo montar la tabla de Arx"; exit 1; }
check "las reglas del set de escaneo están en input y forward, con SYN y ct state new" \
  bash -c 'nft list chain inet arx input | grep -q "ip saddr @scan_block4 tcp flags & (syn | ack) == syn ct state new drop" &&
           nft list chain inet arx forward | grep -q "@scan_block4"'

python3 "$HELPER" serve-host &
ip netns exec "$NS" python3 "$HELPER" serve-ns &
sleep 1
rm -f /tmp/arxlab-ready
ip netns exec "$NS" python3 "$HELPER" established > /tmp/arxlab-est.out 2>&1 &
EST=$!
for _ in $(seq 30); do [ -e /tmp/arxlab-ready ] && break; sleep 0.1; done

python3 "$HELPER" block
check "la IP está en scan_block4 con su plazo" bash -c 'nft list set inet arx scan_block4 | grep -q "10.200.0.2 timeout 1h1m"'

sleep 3.5
conntrack -F >/dev/null 2>&1 && echo "(conntrack vaciado: el flujo abierto se recoge a mitad de camino)"
wait "$EST"
cat /tmp/arxlab-est.out
check "una conexión ya abierta desde esa IP sigue" grep -q ESTABLISHED_OK /tmp/arxlab-est.out
check "y sigue tras vaciar conntrack (sin SYN no se corta)" grep -q PICKUP_OK /tmp/arxlab-est.out
check "una conexión NUEVA desde esa IP se corta" bash -c "! ip netns exec $NS timeout 5 python3 $HELPER new-tcp 2>/dev/null"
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

echo
echo "── $PASS pasan, $FAIL fallan · kernel $(uname -r)"
[ "$FAIL" = 0 ]
