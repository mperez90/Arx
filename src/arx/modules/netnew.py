"""Arx · netnew — cada conexión saliente NUEVA despierta al guardián (W4, 0.1.0).

Hasta ahora, una reverse shell o un C2 que no ejecuta nada (un intérprete que ya corría abre un socket) se veía en el
barrido siguiente, hasta 30 s después. Los servicios ya tienen su perfil de salida en el kernel (lo nuevo se corta y se
avisa en 2 s); esto cubre todo lo demás (sesiones, contenedores, procesos sueltos):

  · una regla en la cadena de salida de Arx registra por NFLOG (grupo 8, prefijo `arxnew:`) la PRIMERA conexión
    nueva de cada USUARIO a cada destino (usuario . dirección . puerto) en 10 minutos: el kernel deduplica con el
    conjunto `seen_new` (con caducidad) y limita la tasa (como mucho 20 por segundo, ráfaga de 50), así que una
    tormenta de conexiones a sitios conocidos no cuesta nada. Con el usuario en la clave (lab de red: con solo el
    destino y una hora, una segunda reverse shell al mismo C2 esperaba al barrido), un webshell de www-data hacia un
    destino que root ya había contactado despierta igual;
  · un hilo lee esos avisos y despierta el barrido (`wake("conn")`), que mira entonces las conexiones con su dueño
    (reverse shells, mineros, C2) en vez de esperar a su turno;
  · lo que llega se cuenta (destinos nuevos por minuto) para `arx doctor`; no se guarda nada del contenido.

Fallo abierto: sin NFLOG (un kernel sin nfnetlink_log, un contenedor sin permisos) todo sigue como antes, por barrido.
"""
from __future__ import annotations

import socket
import struct
import subprocess
import threading
import time

from arx.modules import dnswatch

GROUP = 8
PREFIX = "arxnew:"
RATE = "20/second burst 50 packets"
SEEN_TTL = "10m"
OLD_SETS = ("seen_out4", "seen_out6")    # los de 0.1.0rc2 (solo destino, una hora): se retiran al instalar
WAKE_GAP_S = 5.0          # como mucho un despertar cada 5 s (y solo del barrido ligero: guard.LIGHT_WAKES)

_state = {"mode": "off", "events": 0, "error": None, "last": None}
_stop = threading.Event()


def rules_text(present: str) -> str:
    """Lo que falta en la tabla de Arx para el registro de conexiones nuevas (idempotente). `present`: la tabla con
    handles (`nft -a list table inet arx`): las reglas y conjuntos de antes (solo destino) se retiran."""
    import re
    lines = []
    for line in present.splitlines():
        if f'prefix "{PREFIX}"' in line and any(f"@{o}" in line for o in OLD_SETS):
            m = re.search(r"# handle (\d+)", line)
            if m:
                lines.append(f"delete rule inet arx output handle {m.group(1)}")
    for old in OLD_SETS:
        if f"set {old} " in present:
            lines.append(f"delete set inet arx {old}")
    for fam, sset in (("ip", "seen_new4"), ("ip6", "seen_new6")):
        if f"set {sset} " not in present:
            lines.append(f"add set inet arx {sset} {{ typeof meta skuid . {fam} daddr . tcp dport; "
                         f"flags timeout, dynamic; timeout {SEEN_TTL}; size 65536; }}")
        if f"@{sset} " not in present:
            # el límite ANTES de anotar el destino: lo que llega en plena tormenta no queda como «visto» sin
            # haberse registrado (se registrará cuando baje)
            lines.append(
                f"add rule inet arx output ct state new meta l4proto tcp meta skuid . {fam} daddr . tcp dport "
                f"!= @{sset} limit rate {RATE} update @{sset} {{ meta skuid . {fam} daddr . tcp dport }} "
                f'log prefix "{PREFIX}" group {GROUP}')
    return "\n".join(lines) + ("\n" if lines else "")


def parse(data: bytes) -> int:
    """Cuántos avisos de conexión nueva trae un datagrama de NFLOG (el contenido no interesa)."""
    out, off = 0, 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET:
            a = off + 20
            while a + 4 <= off + length:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                if atype & 0x7FFF == dnswatch.NFULA_PREFIX and data[a + 4:a + alen].startswith(PREFIX.encode()):
                    out += 1
                    break
                a += (alen + 3) & ~3
        off += (length + 3) & ~3
    return out


def _subscribe() -> socket.socket:
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, dnswatch.NETLINK_NETFILTER)
    sock.bind((0, 0))
    attr = dnswatch._attr
    # el manejador de NFLOG por familia ya lo enlaza dnswatch (y enlazarlo otra vez no cambia nada)
    for fam in (socket.AF_INET, socket.AF_INET6):
        dnswatch._config(sock, fam, 0, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_PF_BIND)))
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_BIND)))
    # solo los metadatos: 0 bytes de paquete (no se copia contenido de nadie)
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_MODE, struct.pack("!IBB", 0, 1, 0)))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    except OSError:
        pass
    sock.settimeout(1.0)
    return sock


def install() -> bool:
    from arx.modules import response
    if not response._nft_setup():
        return False
    try:
        present = subprocess.run(["nft", "-a", "list", "table", "inet", "arx"], capture_output=True, text=True,
                                 timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    text = rules_text(present)
    if not text:
        return True

    def run():
        return subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    try:
        return response.own_change(run).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _listen(sock: socket.socket, wake) -> None:
    last_wake: float | None = None   # no 0.0: el reloj monótono empieza en el arranque y una VM recién encendida
                                     # (o un runner de CI) se saltaba el primer aviso
    while not _stop.is_set():
        try:
            data = sock.recv(1 << 16)
        except socket.timeout:
            continue
        except OSError as e:
            _state.update(error=type(e).__name__)
            time.sleep(0.5)
            continue
        n = parse(data)
        if not n:
            continue
        _state["events"] += n
        _state["last"] = time.time()
        now = time.monotonic()
        if wake and (last_wake is None or now - last_wake >= WAKE_GAP_S):
            last_wake = now
            wake("conn")
    _state["mode"] = "off"


def start(wake) -> bool:
    """Desde el guardián (root, con nftables). False si no se puede: queda el barrido."""
    if _state["mode"] == "on":
        return True
    try:
        if not install():
            _state.update(mode="unavailable", error="nft")
            return False
        sock = _subscribe()
    except (OSError, AttributeError) as e:
        _state.update(mode="unavailable", error=type(e).__name__)
        return False
    _stop.clear()
    _state.update(mode="on", error=None)
    threading.Thread(target=_listen, args=(sock, wake), name="arx-netnew", daemon=True).start()
    return True


def status() -> dict:
    return dict(_state)
