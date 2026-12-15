"""Arx · netguard: resolver nombres (DNS) nunca en un hilo de Arx (revisión L4, punto 9 de L4-8).

Por qué. `getaddrinfo` no tiene plazo: con un resolutor que no contesta (caído, filtrado, o lento a propósito) el hilo
que llama se queda dentro de la biblioteca de C el tiempo que el resolutor decida (`options timeout:30 attempts:5` son
minutos), y un hilo de Python no se puede matar. Toda la red de Arx (el modelo de IA, las vacunas, la red de Arx, la
telemetría, el testigo, las exportaciones) pasa por ahí: urllib, http.client y `socket.create_connection` resuelven el
nombre con `socket.getaddrinfo` antes de conectar.

Cómo. `install()` (lo hace la CLI al arrancar, también el servicio) sustituye `socket.getaddrinfo` del proceso por una
versión que hace la resolución en el trabajador desechable con plazo (fsworker, op «resolve»): si no contesta en
DNS_DEADLINE_S, el trabajador se tira y el hilo de Arx vuelve con `socket.gaierror` (EAI_AGAIN), como si el resolutor
hubiera fallado. Lo que no necesita resolutor (una IP, sin nombre, AI_NUMERICHOST) va directo. La conexión sigue siendo
la de siempre al resultado ya resuelto, y TLS usa el nombre original para SNI y para comprobar el certificado (urllib
y http.client pasan el nombre, no la IP, a `wrap_socket`): solo cambia QUIÉN resuelve.

El trabajador usa la `getaddrinfo` de verdad (es otro proceso: no instala nada). Lo resuelto se recuerda CACHE_S.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time

DNS_DEADLINE_S = 10.0   # glibc: 5 s por intento y servidor por defecto; lo que pase de esto es un resolutor que no está
CACHE_S = 30.0
NEGATIVE_S = 5.0        # revisión L4 ronda 3: un resolutor que no contesta se recuerda así: no 10 s por cada consulta
FQDN_S = 600.0
_cache: dict = {}
_neg: dict = {}         # clave → (caduca, gaierror) de lo que no contestó a tiempo
_inflight: dict = {}    # clave → [Event, resultado o excepción]: una consulta igual en vuelo se espera, no se repite
_lock = threading.Lock()
_ORIG = getattr(socket, "_arx_orig_getaddrinfo", socket.getaddrinfo)


def _numeric(host) -> bool:
    if host is None or host == "" or host == b"":
        return True
    h = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
    try:
        ipaddress.ip_address(h.split("%", 1)[0])
        return True
    except ValueError:
        return False


def resolve(host, port=None, family=0, type=0, proto=0, flags=0):  # noqa: A002 - la firma de socket.getaddrinfo
    """`socket.getaddrinfo`, con la resolución en el trabajador desechable y un plazo duro."""
    if _numeric(host) or flags & getattr(socket, "AI_NUMERICHOST", 0):
        return _ORIG(host, port, family, type, proto, flags)
    name = host.decode("idna") if isinstance(host, bytes) else str(host)
    key = (name, port, int(family), int(type), int(proto), int(flags))
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return list(hit[1])
        neg = _neg.get(key)
        if neg and neg[0] > now:
            raise neg[1]
        slot = _inflight.get(key)
        mine = slot is None
        if mine:
            slot = _inflight[key] = [threading.Event(), None]
    if not mine:   # la misma consulta ya va en camino: se espera su respuesta (con el mismo plazo)
        if not slot[0].wait(DNS_DEADLINE_S + 1):
            raise socket.gaierror(socket.EAI_AGAIN, f"name resolution for {name} did not answer in time")
        if isinstance(slot[1], BaseException):
            raise slot[1]
        return list(slot[1])
    try:
        out = _ask(name, port, family, type, proto, flags)
        slot[1] = tuple(out)
        with _lock:
            if len(_cache) > 256:
                _cache.clear()
            _cache[key] = (time.monotonic() + CACHE_S, tuple(out))
        return out
    except socket.gaierror as e:
        slot[1] = e
        if e.errno == socket.EAI_AGAIN:
            with _lock:
                if len(_neg) > 256:
                    _neg.clear()
                _neg[key] = (time.monotonic() + NEGATIVE_S, e)
        raise
    finally:
        with _lock:
            _inflight.pop(key, None)
        slot[0].set()


def _ask(name, port, family, type, proto, flags):  # noqa: A002
    from arx.modules import fsworker
    got = fsworker.call({"op": "resolve", "path": name, "port": port, "family": int(family), "type": int(type),
                         "proto": int(proto), "flags": int(flags)}, deadline_s=DNS_DEADLINE_S, anyos=True)
    meta = got[0] if got else None
    if not meta:
        raise socket.gaierror(socket.EAI_AGAIN, f"name resolution for {name} did not answer in {DNS_DEADLINE_S:g} s")
    if meta.get("gaierror"):
        code, msg = meta["gaierror"]
        raise socket.gaierror(int(code), str(msg))
    return [(socket.AddressFamily(fam), socket.SocketKind(typ), int(pro), str(canon or ""), tuple(sa))
            for fam, typ, pro, canon, sa in meta.get("addrs") or []]


_fqdn: dict = {}


def fqdn(name: str = "") -> str:
    """`socket.getfqdn()` sin esperar a un resolutor que no contesta (gethostbyaddr no pasa por getaddrinfo): en el
    trabajador con plazo y recordado FQDN_S; si no contesta, el nombre corto del equipo (revisión L4 ronda 3)."""
    now = time.monotonic()
    hit = _fqdn.get(name)
    if hit and hit[0] > now:
        return hit[1]
    from arx.modules import fsworker
    got = fsworker.call({"op": "fqdn", "path": name}, deadline_s=DNS_DEADLINE_S, anyos=True)
    out = ((got[0] or {}).get("fqdn") if got else None) or name or socket.gethostname()
    _fqdn[name] = (now + (FQDN_S if got else NEGATIVE_S), out)
    return out


def install() -> None:
    """Desde ya, en este proceso, toda resolución de nombres va al trabajador con plazo."""
    if getattr(socket, "_arx_orig_getaddrinfo", None) is None:
        socket._arx_orig_getaddrinfo = socket.getaddrinfo
    socket.getaddrinfo = resolve


def uninstall() -> None:
    orig = getattr(socket, "_arx_orig_getaddrinfo", None)
    if orig is not None:
        socket.getaddrinfo = orig
    with _lock:
        _cache.clear()
        _neg.clear()
    _fqdn.clear()


def installed() -> bool:
    return socket.getaddrinfo is resolve
