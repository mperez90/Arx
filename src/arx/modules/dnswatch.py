"""Arx · dnswatch — qué dominios consulta cada servicio (F18.3).

Una regla de nftables por servicio vigilado registra sus consultas DNS por NFLOG, con un prefijo que
dice de qué servicio son (sin tocar marcas de paquete, que otros usan para enrutar). Un hilo las lee
(netlink, biblioteca estándar) y saca el nombre consultado. Se aprende por dominio registrable
(`cloudfront.net`, no `d3x9…cloudfront.net`): un CDN que rota subdominios no es noticia; un dominio
nuevo, sí, y uno con pinta de generado por un malware (DGA), más.

No se corta la consulta: la conexión al destino nuevo ya la corta el perfil de red del servicio.
"""
from __future__ import annotations

import collections
import errno
import math
import os
import re
import socket
import struct
import subprocess  # noqa: F401 - las pruebas sustituyen subprocess.run a través de este módulo
import threading
import time

from arx import runcmd
from arx.textio import textlines

NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET, NFULNL_MSG_CONFIG = 0, 1
NFULA_PAYLOAD, NFULA_PREFIX = 9, 10
NFULA_CFG_CMD, NFULA_CFG_MODE = 1, 2
CMD_BIND, CMD_PF_BIND, CMD_PF_UNBIND = 1, 3, 4
COPY_PACKET = 2
GROUP = 7
PREFIX = "arxdns:"
CHAIN = "dnslog"
MAX_EVENTS = 4000

_events: collections.deque = collections.deque(maxlen=MAX_EVENTS)
# Las reglas de la cadena se mantienen por INCREMENTOS (M5.4): un servicio de vida corta (el tick del piloto, sysstat) que entra
# y sale cambiaba la firma, y cada cambio relistaba la tabla y recargaba todas las reglas (0,07 % de un núcleo). Ahora: la cadena
# se comprueba una vez por vida de la tabla; un servicio que entra añade SU regla; uno que sale no recarga nada (su regla queda
# muerta: el cgroup ya no existe); y cuando las muertas pasan de STALE_MAX (y han pasado COMPACT_MIN_S desde la última vez) se
# reconstruye la cadena una vez. Una tabla nueva (`response.tracking_epoch`) lo reconstruye todo.
STALE_MAX = 16
COMPACT_MIN_S = 60.0
_state = {"running": False, "rules": None, "installed": None, "epoch": None, "stale": 0, "compacted": 0.0}
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$")
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


# ── el paquete DNS ───────────────────────────────────────────────────────────
def qname(packet: bytes) -> str | None:
    """El nombre de la primera pregunta de una consulta DNS (paquete IP entero, v4 o v6, sobre UDP)."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        ihl = (packet[0] & 0x0F) * 4
        if len(packet) < ihl + 8 or packet[9] != 17:
            return None
        udp = ihl
    elif version == 6:
        if len(packet) < 48 or packet[6] != 17:  # sin cabeceras de extensión: lo normal para DNS
            return None
        udp = 40
    else:
        return None
    dns = packet[udp + 8:]
    if len(dns) < 13 or struct.unpack_from("!H", dns, 4)[0] < 1 or dns[2] & 0x80:  # sin preguntas, o es respuesta
        return None
    labels, off = [], 12
    while off < len(dns):
        n = dns[off]
        if n == 0:
            break
        if n & 0xC0 or off + 1 + n > len(dns) or len(labels) >= 64:
            return None
        label = dns[off + 1:off + 1 + n].decode("ascii", "replace").lower()
        if not _LABEL_RE.match(label):
            return None
        labels.append(label)
        off += 1 + n
    return ".".join(labels) or None


def registrable(name: str) -> str:
    """Dominio registrable aproximado, sin lista de sufijos: `a.b.example.com` → `example.com`,
    `x.example.co.uk` → `example.co.uk`."""
    labels = name.rstrip(".").lower().split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def dga_like(domain: str) -> bool:
    """¿Parece generado por un malware? Conservador: solo la etiqueta registrable larga y aleatoria."""
    label = registrable(domain).split(".")[0]
    if len(label) < 12:
        return False
    counts = collections.Counter(label)
    entropy = -sum(c / len(label) * math.log2(c / len(label)) for c in counts.values())
    digits = sum(ch.isdigit() for ch in label) / len(label)
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)), default=0)
    return entropy >= 3.6 or (digits >= 0.3 and entropy >= 3.0) or run >= 6


def ignored(name: str) -> bool:
    """Lo que no dice nada de un servicio: búsquedas inversas, mDNS, el propio host."""
    return name.endswith((".arpa", ".local", ".localdomain", ".internal", ".lan")) or "." not in name \
        or name in ("localhost",)


# ── NFLOG ────────────────────────────────────────────────────────────────────
def parse(data: bytes) -> list[tuple[str, bytes]]:
    """(prefijo, paquete) de cada mensaje NFLOG de un datagrama."""
    out, off = [], 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET:
            prefix, payload, a = "", b"", off + 16 + 4  # nlmsghdr + nfgenmsg
            while a + 4 <= off + length:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                value = data[a + 4:a + alen]
                if atype & 0x7FFF == NFULA_PREFIX:
                    prefix = value.split(b"\0", 1)[0].decode("ascii", "replace")
                elif atype & 0x7FFF == NFULA_PAYLOAD:
                    payload = bytes(value)
                a += (alen + 3) & ~3
            if prefix.startswith(PREFIX) and payload:
                out.append((prefix[len(PREFIX):].strip(), payload))
        off += (length + 3) & ~3
    return out


NLM_F_REQUEST, NLM_F_ACK, NLMSG_ERROR = 1, 4, 2
ACK_WAIT_S = 2.0
# Verificación final, punto 5: lo que puede durar una suscripción entera (enlace, modo y reintentos del ACK). Se hace
# con _sub_lock tomado (G-N8): con los ACK perdidos eran unos 12 s y el relanzado de vitals esperaba todo ese tiempo
SUBSCRIBE_BUDGET_S = 4.0
_seq = [0]


class AckLost(OSError):
    """G-N1: el kernel tiró mensajes (ENOBUFS) mientras se esperaba la respuesta: puede que el ACK fuera uno de ellos.
    No es un fallo de la suscripción: se comprueba con el siguiente mensaje con ACK (el MODE solo vale si el grupo es
    de este socket: EPERM si es de otro, ENODEV si no hay nadie)."""


RCVBUF = 2 * 1024 * 1024


def _new_socket(rcvbuf: int = RCVBUF) -> socket.socket:
    """Un socket de NETLINK_NETFILTER con el buffer de recepción ya grande ANTES de enlazar el grupo (G-N1: subirlo
    después dejaba que una ráfaga de paquetes llenara el de por defecto mientras se esperaba el ACK). Como root se
    fuerza (SO_RCVBUFFORCE pasa por encima de net.core.rmem_max); si no, lo que permita el sistema."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, rcvbuf)
            break
        except OSError:
            continue
    return sock


def _config_checked(sock: socket.socket, family: int, res_id: int, attrs: bytes, tries: int = 3,
                    deadline: float | None = None) -> bool:
    """Un mensaje con ACK; si el ACK se perdió por ENOBUFS, se reintenta (los de NFLOG son idempotentes). Devuelve
    True si el kernel dijo que sí, False si las respuestas se perdieron todas o se acabó el plazo (quien llama verifica
    con el siguiente). Un error del kernel (EPERM, EBUSY…) lanza."""
    for _ in range(tries):
        wait = ACK_WAIT_S if deadline is None else min(ACK_WAIT_S, deadline - time.monotonic())
        if wait <= 0:
            return False
        try:
            _config(sock, family, res_id, attrs, ack=True, wait=wait)
            return True
        except AckLost:
            continue
    return False


def _config(sock: socket.socket, family: int, res_id: int, attrs: bytes, ack: bool = False,
            wait: float | None = None) -> None:
    """Un mensaje de configuración de NFLOG. Con `ack` (revisión G1), se pide y se lee la respuesta del kernel: un
    fallo (EPERM porque otro socket ya tiene ese grupo, EBUSY…) lanza OSError en vez de quedar sin leer."""
    body = struct.pack("=BBH", family, 0, socket.htons(res_id)) + attrs
    _seq[0] = (_seq[0] + 1) & 0x7FFFFFFF
    seq = _seq[0]
    flags = NLM_F_REQUEST | (NLM_F_ACK if ack else 0)
    sock.send(struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG, flags, seq, 0)
              + body)
    if ack:
        _read_ack(sock, seq, ACK_WAIT_S if wait is None else wait)


def _read_ack(sock: socket.socket, seq: int, wait: float | None = None) -> None:
    """Espera el NLMSG_ERROR de ese mensaje (0 = bien). Lo demás que llegue entre medias (paquetes) se descarta: la
    suscripción aún no está en uso."""
    old = sock.gettimeout()
    deadline = time.monotonic() + (ACK_WAIT_S if wait is None else wait)
    dropped = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                if dropped:   # G-N1: el ACK pudo ser uno de los tirados: quien llama lo verifica
                    raise AckLost(errno.ENOBUFS, "NFLOG: messages dropped while waiting for the answer")
                raise OSError(errno.ETIMEDOUT, "NFLOG: no answer from the kernel")
            sock.settimeout(left)
            try:
                data = sock.recv(1 << 16)
            except OSError as e:
                if e.errno in (errno.ENOBUFS, 105):   # 105: ENOBUFS de Linux (las pruebas lo usan literal)
                    dropped = True   # se siguen leyendo: el ACK puede estar aún en la cola, detrás de los paquetes
                    continue
                raise
            off = 0
            while off + 16 <= len(data):
                length, mtype, _flags, mseq, _pid = struct.unpack_from("=IHHII", data, off)
                if length < 16:
                    break
                if mtype == NLMSG_ERROR and mseq == seq and off + 20 <= len(data):
                    code = struct.unpack_from("=i", data, off + 16)[0]
                    if code:
                        raise OSError(-code, f"NFLOG: {os.strerror(-code)}")
                    return
                off += (length + 3) & ~3
    except socket.timeout:
        if dropped:
            raise AckLost(errno.ENOBUFS, "NFLOG: messages dropped while waiting for the answer") from None
        raise OSError(errno.ETIMEDOUT, "NFLOG: no answer from the kernel") from None
    finally:
        try:
            sock.settimeout(old)
        except OSError:
            pass


def _attr(atype: int, value: bytes) -> bytes:
    raw = struct.pack("=HH", 4 + len(value), atype) + value
    return raw + b"\0" * ((-len(raw)) % 4)


def _subscribe() -> socket.socket:
    """Un socket suscrito al grupo de NFLOG de DNS. Revisión G1: el kernel rechaza (EPERM) enlazar un grupo que ya tiene
    otro socket, y sin ACK nadie lo leía: el socket nuevo quedaba sordo y, al cerrarse el viejo, el grupo sin nadie.
    Ahora el enlace del grupo y el modo piden ACK y un fallo lanza (quien llama cierra el viejo ANTES y reintenta)."""
    sock = _new_socket()
    try:
        sock.bind((0, 0))
        for fam in (socket.AF_INET, socket.AF_INET6):   # sin efecto desde Linux 3.17: su respuesta no importa
            _config(sock, fam, 0, _attr(NFULA_CFG_CMD, struct.pack("=B", CMD_PF_UNBIND)))
            _config(sock, fam, 0, _attr(NFULA_CFG_CMD, struct.pack("=B", CMD_PF_BIND)))
        bind_and_mode(sock, GROUP, struct.pack("!IBB", 512, COPY_PACKET, 0))
    except BaseException:
        sock.close()
        raise
    return sock


def bind_and_mode(sock: socket.socket, group: int, mode: bytes) -> None:
    """El enlace del grupo y su modo, con ACK (G1). G-N1: un ENOBUFS mientras se espera el ACK del enlace no lo da por
    fallido: el MODE con ACK lo verifica (solo vale si el grupo es de este socket); si tampoco hay respuesta del MODE en
    varios intentos, ETIMEDOUT (quien llama queda «sordo» y vitals lo reintenta)."""
    # el enlace y el modo en UN mensaje (el kernel crea la instancia y le aplica el modo en la misma llamada): su ACK
    # llega con la cola aún vacía, antes de que la ráfaga la llene
    deadline = time.monotonic() + SUBSCRIBE_BUDGET_S
    try:
        _config(sock, socket.AF_UNSPEC, group, _attr(NFULA_CFG_CMD, struct.pack("=B", CMD_BIND)) +
                _attr(NFULA_CFG_MODE, mode), ack=True, wait=min(ACK_WAIT_S, SUBSCRIBE_BUDGET_S))
        return
    except AckLost:
        pass
    if not _config_checked(sock, socket.AF_UNSPEC, group, _attr(NFULA_CFG_MODE, mode), tries=5, deadline=deadline):
        raise OSError(errno.ETIMEDOUT, "NFLOG: the kernel's answers were dropped (ENOBUFS) every time")


# Revisión 0.1.2, 04-A2: `except OSError: continue` sin pausa. Un socket que falla siempre (EBADF tras un cierre, un
# error del subsistema) era un bucle caliente al 100 % de un núcleo, y ciego. Ahora: ENOBUFS (el kernel tiró mensajes;
# el socket sigue bien) se cuenta y se sigue; cualquier otro error espera con retroceso exponencial y, al tercero
# seguido, se rehace la suscripción. El recv despierta cada IDLE_BEAT_S aunque no haya DNS: el latido dice al
# guardián que el hilo sigue vivo y no colgado.
IDLE_BEAT_S = 60.0
STALE_S = 300.0
RECREATE_AFTER = 3
BACKOFF_MAX_S = 30.0
_gen = [0]
_thread: list = [None]
_sock: list = [None]   # el socket suscrito ahora (restart lo cierra antes de suscribir otro: G1)


def _close(sock) -> None:
    try:
        if sock is not None:
            sock.close()
    except Exception:  # noqa: BLE001 - cerrar lo que ya no se usa nunca falla hacia fuera
        pass


# G-N8 (0.1.2): el hilo que se vuelve a suscribir solo y el relanzado de vitals podían cruzarse sin cerrojo y dejar
# un socket huérfano con el grupo (y el nuevo, negado) hasta el relanzado siguiente. Los dos pasan por aquí.
_sub_lock = threading.RLock()


def _resubscribe(sock, gen: int | None = None):
    """Cierra el socket viejo y suscribe uno nuevo (en ese orden: con el viejo abierto el kernel niega el grupo).
    Devuelve el nuevo, o None si no se pudo (queda «sordo» hasta el próximo intento, y vitals lo ve). Con `gen`, solo
    si esa generación sigue siendo la de ahora (si vitals ya relanzó, el hilo viejo cierra lo suyo y se va)."""
    with _sub_lock:
        if gen is not None and _gen[0] != gen:
            if _sock[0] is not sock:
                _close(sock)
            return None
        _close(sock)
        try:
            new = _subscribe()
        except (OSError, AttributeError) as e:
            _state.update(deaf=True, error=f"{type(e).__name__}: {e}"[:120])
            _sock[0] = None
            return None
        _state.update(deaf=False)
        _sock[0] = new
    try:
        new.settimeout(IDLE_BEAT_S)
    except OSError:
        pass
    return new


def _backoff(fails: int) -> float:
    return min(BACKOFF_MAX_S, 0.1 * 2 ** fails)


def _listen(sock: socket.socket, gen: int | None = None) -> None:
    gen = _gen[0] if gen is None else gen   # sin generación: la de ahora (las pruebas lo llaman así)
    fails = 0
    try:
        sock.settimeout(IDLE_BEAT_S)
    except OSError:
        pass
    while _gen[0] == gen:
        _state["beat"] = time.monotonic()
        try:
            if sock is None:
                raise OSError(errno.EBADF, "no subscription")
            data = sock.recv(1 << 16)
            fails = 0
        except socket.timeout:
            continue
        except OSError as e:
            if e.errno in (errno.ENOBUFS, 105):   # 105: ENOBUFS de Linux (las pruebas lo usan literal)
                _state["lost"] = int(_state.get("lost") or 0) + 1
                continue
            fails += 1
            _state.update(error=type(e).__name__, errors=int(_state.get("errors") or 0) + 1)
            time.sleep(_backoff(fails))
            if (sock is None or fails % RECREATE_AFTER == 0) and _gen[0] == gen:
                sock = _resubscribe(sock, gen)
            continue
        for unit, packet in parse(data):
            name = qname(packet)
            if name and _UNIT_RE.match(unit) and not ignored(name):
                _events.append((unit, name))
    if _sock[0] is not sock:
        _close(sock)   # el de una generación vieja (el de ahora es de otro hilo y lo cierra restart)


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def status() -> dict:
    """Para watch.json y doctor (G-N1)."""
    t = _thread[0]
    return {"on": bool(_state.get("running") and t is not None and t.is_alive() and not _state.get("deaf")),
            "wanted": bool(_state.get("wanted")), "deaf": bool(_state.get("deaf")), "error": _state.get("error"),
            "lost": int(_state.get("lost") or 0), "group": GROUP}


def health() -> dict:
    t = _thread[0]
    beat = _state.get("beat")
    return {"alive": t is not None and t.is_alive() and not _state.get("deaf"),
            "idle_s": None if beat is None else time.monotonic() - beat, "stale_s": STALE_S,
            "error": _state.get("error"), "deaf": bool(_state.get("deaf"))}


def restart() -> bool:
    """Un hilo y un socket nuevos. El socket viejo se cierra ANTES de suscribir el nuevo (G1); si el kernel aún no lo
    soltó (el hilo viejo sigue dentro de su recv), falla y vitals lo reintenta con su espera."""
    with _sub_lock:   # G-N8: sin cruzarse con un hilo que se está volviendo a suscribir
        _gen[0] += 1
        _state["running"] = False
        _close(_sock[0])
        _sock[0] = None
        return start()


def start() -> bool:
    if _state["running"] and _thread[0] is not None and _thread[0].is_alive():
        return True
    with _sub_lock:
        return _start_locked()


def _start_locked() -> bool:
    try:
        sock = _subscribe()
    except (OSError, AttributeError) as e:
        # G-N1: siendo root con netlink, un fallo de la suscripción (ENOBUFS, sin ACK, el grupo de otro programa como
        # ulogd) no es «aquí no hay»: queda pedido, vitals lo reintenta y doctor lo dice
        _state.update(deaf=True, error=f"{type(e).__name__}: {e}"[:120],
                      wanted=isinstance(e, OSError) and _is_root())   # sin netlink es AttributeError
        return False
    _sock[0] = sock
    _state.update(deaf=False, wanted=True)
    _state["beat"] = time.monotonic()
    t = threading.Thread(target=_listen, args=(sock, _gen[0]), name="arx-dns", daemon=True)
    _thread[0] = t
    t.start()
    _state["running"] = True
    return True


def drain() -> list[tuple[str, str]]:
    out = []
    while _events:
        out.append(_events.popleft())
    return out


# ── las reglas: una por servicio, con su prefijo ──────────────────────────────
def rules_text(paths: list[str], flush: bool = True) -> str:
    lines = [f"flush chain inet arx {CHAIN}"] if flush else []
    for path in paths:
        unit = path.rsplit("/", 1)[-1]
        lines.append(f'add rule inet arx {CHAIN} socket cgroupv2 level {path.count("/") + 1} "{path}" '
                     f'log prefix "{PREFIX}{unit}" group {GROUP}')
    return "\n".join(lines) + "\n"


def _epoch() -> int:
    from arx.modules import response  # perezoso: response no importa este módulo, pero tampoco hace falta antes
    return response.tracking_epoch()


def _mono() -> float:
    return time.monotonic()


def _nft(*argv: str, text: str | None = None):
    from arx.modules import response  # perezoso, como en _epoch

    def run():
        return runcmd.run(["nft", *argv], input=text, capture_output=True, text=True, timeout=15)
    # Solo la cadena de DNS: no saca ningún bloqueo del kernel, y la reposición no tiene que volver a preguntar (M5.3).
    # Solo si añade algo: vaciar una cadena ya vacía no sube la generación, y un +1 ajeno entre medias pasaría por
    # nuestro (RV de Q a 6692652)
    adds = argv[:1] == ("add",) or any(line.startswith("add ") for line in textlines((text or "")))
    return response.own_change(run) if adds else run()


def _ensure_chain() -> None:
    """La cadena y el salto a ella, si faltan (se mira UNA vez por vida de la tabla)."""
    from arx.modules import response  # la estructura de la tabla, por generación si ya se leyó en este barrido
    listing = response._table_listing() or ""
    if f"chain {CHAIN} " not in listing:
        _nft("add", "chain", "inet", "arx", CHAIN)
    if f"jump {CHAIN}" not in listing:
        _nft("add", "rule", "inet", "arx", "output", "meta", "l4proto", "udp", "th", "dport", "53", "jump", CHAIN)


def _load(paths: list[str], flush: bool) -> list[str]:
    """Carga las reglas de esos servicios; devuelve las que quedaron cargadas. Si el lote falla (un servicio que se paró entre
    medias), regla a regla, sin él."""
    r = _nft("-f", "-", text=rules_text(paths, flush=flush))
    if r.returncode == 0:
        return list(paths)
    if flush:
        _nft("flush", "chain", "inet", "arx", CHAIN)
    done = []
    for path in paths:
        if _nft("-f", "-", text=rules_text([path], flush=False)).returncode == 0:
            done.append(path)
    return done


def sync(paths: list[str], signature) -> None:
    """Pone la cadena al día con los servicios (y sus cgroups) de `signature`: de forma incremental si puede."""
    try:
        epoch = _epoch()
        if signature == _state["rules"] and epoch == _state["epoch"]:
            return
        current = {path: ident for path, ident in signature}
        now = _mono()
        installed = _state["installed"]
        if installed is None or epoch != _state["epoch"]:  # la primera vez, o la tabla es otra: todo
            _build(paths, current, epoch, ensure=True, now=now)
            _state["rules"] = signature
            return
        gone = [p for p in installed if p not in current]
        added = [p for p in paths if installed.get(p, object()) != current.get(p)]
        replaced = sum(1 for p in added if p in installed)
        stale = _state["stale"] + len(gone) + replaced
        if stale > STALE_MAX and now - _state["compacted"] >= COMPACT_MIN_S:
            _build(paths, current, epoch, ensure=False, now=now)
            _state["rules"] = signature
            return
        for p in gone:
            installed.pop(p)  # su regla queda muerta en la cadena: no se recarga nada por que un servicio salga
        _state["stale"] = stale
        loaded = _load(added, flush=False) if added else []
        for p in loaded:
            installed[p] = current[p]
        if len(loaded) == len(added):
            _state["rules"] = signature
        # si alguna no cargó (se paró antes de tiempo), la firma no se da por vista: se reintenta en el barrido siguiente
    except Exception:  # sin la cadena no hay DNS por servicio, pero el barrido sigue
        return


def _build(paths: list[str], current: dict, epoch: int, ensure: bool, now: float) -> None:
    if ensure:
        _ensure_chain()
    loaded = _load(paths, flush=True)
    _state.update(installed={p: current[p] for p in loaded}, epoch=epoch, stale=0, compacted=now)
