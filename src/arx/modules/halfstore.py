"""Arx · halfstore: el valor de las dos mitades, de un gate al siguiente del mismo arranque, sin pasar por el disco.

El gate lo guarda en memoria `memfd_secret` (fuera del mapa directo del núcleo: no la leen /proc/kcore, ni BPF, ni el
swap) y deja ese descriptor a systemd (FDSTORE de arx-gate.service). El gate siguiente (un reinicio, una caída con
Restart=) lo recibe en LISTEN_FDS y lo lee. Se quita del FDSTORE con `protect off` y al retirar Arx. Sin secretmem en
el núcleo, nada aquí: lo lleva el relevo del conjunto fijado.
"""
from __future__ import annotations

import ctypes
import mmap
import os
import platform
import socket

from arx.modules import vitals

FDNAME = "arx-tpm-half"
# dos nombres: al rotar la mitad del TPM, el valor nuevo se guarda con el otro ANTES de apuntar la rotación, y el de antes
# se quita después (FileDescriptorStoreMax=2): un corte en medio deja siempre uno que vale
FDNAMES = (FDNAME, FDNAME + "-2")
SIZE = 32
SYS_MEMFD_SECRET = {"x86_64": 447, "aarch64": 447, "arm64": 447}   # el mismo número en las dos ABI de 64 bits
LISTEN_FDS_START = 3


def _syscall_number() -> int | None:
    return SYS_MEMFD_SECRET.get(platform.machine())


def create(value: bytes) -> int | None:
    """Un descriptor memfd_secret con el valor dentro; None si el núcleo no lo tiene (sin secretmem, otra
    arquitectura, otro sistema)."""
    nr = _syscall_number()
    if nr is None or len(value) != SIZE:
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.syscall(nr, 0)
    except (OSError, AttributeError) as e:
        vitals.swallowed("halfstore.create", e)
        return None
    if fd < 0:
        return None
    try:
        os.ftruncate(fd, SIZE)
        with mmap.mmap(fd, SIZE) as m:
            m.write(value)
        return fd
    except (OSError, ValueError) as e:
        vitals.swallowed("halfstore.create.write", e)
        os.close(fd)
        return None


def read(fd: int) -> bytes | None:
    try:
        with mmap.mmap(fd, SIZE, prot=mmap.PROT_READ) as m:
            got = bytes(m[:SIZE])
    except (OSError, ValueError) as e:
        vitals.swallowed("halfstore.read", e)
        return None
    return got if len(got) == SIZE and any(got) else None


def _notify(payload: bytes, fds: list[int]) -> bool:
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _ints(fds).tobytes())] if fds else []
            s.sendmsg([payload], anc)
        return True
    except OSError as e:
        vitals.swallowed("halfstore._notify", e)
        return False


def _ints(fds: list[int]):
    import array
    return array.array("i", fds)


def store(fd: int, name: str = FDNAME) -> bool:
    """Deja el descriptor a systemd (FDSTORE=1). Lo manda el proceso principal (NotifyAccess=main)."""
    return _notify(os.fsencode(f"FDSTORE=1\nFDNAME={name}"), [fd])


def forget(name: str | None = None) -> bool:
    """Lo quita del FDSTORE (protect off, la retirada de Arx: los dos nombres; tras una rotación, el de antes)."""
    return all([_notify(os.fsencode(f"FDSTOREREMOVE=1\nFDNAME={n}"), []) for n in ([name] if name else FDNAMES)])


def received() -> list[tuple[str, int]]:
    """Los descriptores que systemd devolvió a este gate con uno de sus nombres (LISTEN_FDS / LISTEN_FDNAMES)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return []
    try:
        n = int(os.environ.get("LISTEN_FDS") or "0")
    except ValueError:
        return []
    names = (os.environ.get("LISTEN_FDNAMES") or "").split(":")
    return [(names[i], LISTEN_FDS_START + i) for i in range(n) if i < len(names) and names[i] in FDNAMES]


def take() -> list[tuple[str, bytes]]:
    """Los valores que dejó el gate anterior de este arranque, con su nombre (uno; dos si una rotación se cortó), si
    systemd los devolvió (y los deja guardados para el siguiente: los descriptores siguen en el FDSTORE)."""
    out = []
    for name, fd in received():
        try:
            value = read(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if value is not None:
            out.append((name, value))
    return out


def keep(value: bytes, name: str = FDNAME) -> bool:
    """Lo guarda para el gate siguiente de este arranque: memfd_secret y FDSTORE. False sin secretmem o sin systemd."""
    fd = create(value)
    if fd is None:
        return False
    try:
        return store(fd, name)
    finally:
        os.close(fd)


def other(name: str | None) -> str:
    """El otro de los dos nombres."""
    return FDNAMES[1] if name == FDNAMES[0] else FDNAMES[0]
