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
_cache: dict = {}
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
    from arx.modules import fsworker
    got = fsworker.call({"op": "resolve", "path": name, "port": port, "family": int(family), "type": int(type),
                         "proto": int(proto), "flags": int(flags)}, deadline_s=DNS_DEADLINE_S, anyos=True)
    meta = got[0] if got else None
    if not meta:
        raise socket.gaierror(socket.EAI_AGAIN, f"name resolution for {name} did not answer in {DNS_DEADLINE_S:g} s")
    if meta.get("gaierror"):
        code, msg = meta["gaierror"]
        raise socket.gaierror(int(code), str(msg))
    out = []
    for fam, typ, pro, canon, sa in meta.get("addrs") or []:
        out.append((socket.AddressFamily(fam), socket.SocketKind(typ), int(pro), str(canon or ""), tuple(sa)))
    with _lock:
        if len(_cache) > 256:
            _cache.clear()
        _cache[key] = (now + CACHE_S, tuple(out))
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


def installed() -> bool:
    return socket.getaddrinfo is resolve
