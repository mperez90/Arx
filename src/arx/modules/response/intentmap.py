"""Arx · response · intentmap: las intenciones, en un mapa del núcleo fijado en bpffs.

Una intención se anota antes de actuar en /run/arx o en el disco de estado. Cuando ninguno admite nada, va a este mapa:
su memoria se aparta entera al crearlo (una tabla hash sin NO_PREALLOC), así que anotar en él no depende del sitio que
quede en ningún sistema de ficheros, y al estar fijado sobrevive a la muerte del servicio (no a un reinicio, como /run).
Cada intención es su JSON comprimido, en trozos de tamaño fijo: clave = marca (8 bytes) + número de trozo; valor =
cabecera (trozos, largo de este, comprobación del conjunto) + datos. El trozo 0 se escribe el último: mientras no esté,
no hay intención."""
from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
import struct
import sys
import time
import zlib

from arx.modules import treeops

NAME = "arx-intents"            # su nombre en bpffs (los conjuntos de programas de Arx llevan otro prefijo)
MAP_NAME = b"arx_intents"
KEY = struct.Struct("<8sI")
HEAD = struct.Struct("<HHI")    # trozos, bytes de este trozo, crc32 de todo
VALUE = 1024
ENTRIES = 512
PARTS_MAX = 64
LOOSE_S = 60.0
RAW_MAX = 1 << 20               # lo que se lee de una intención, como de su fichero


def path() -> str | None:
    """Dónde está el mapa, o None si aquí no se usa: hace falta root en Linux, y con directorios propios ($ARX_STATE_DIR,
    $ARX_RUN_DIR: pruebas e instalaciones a medida) no se toca el del sistema."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or os.environ.get("ARX_STATE_DIR") or \
            os.environ.get("ARX_RUN_DIR"):
        return None
    from arx.modules import bpflsm
    return os.path.join(bpflsm.pin_root(), NAME)


def _open(write: bool = True) -> int | None:
    """Un descriptor del mapa, si está y es el de Arx (en un bpffs, de root, con su forma). Para escribir, con el conjunto
    fijado de la autoprotección, solo lo tienen el gate y el guardián (Keeper lo pone entre los suyos)."""
    p = path()
    if p is None:
        return None
    try:
        st = os.lstat(p)
    except OSError:
        return None
    from arx.modules import bpflsm
    if st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or bpflsm.pin_root_ok(os.path.dirname(p)) is False:
        return None
    try:
        fd = bpflsm.obj_get(p, 0 if write else bpflsm.BPF_F_RDONLY)
    except OSError:
        return None
    try:
        i = bpflsm.map_info(fd)
        if (i["type"], i["key"], i["value"], i["name"]) == \
                (bpflsm.BPF_MAP_TYPE_HASH, KEY.size, VALUE, MAP_NAME.decode()):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


_loose: dict[str, float] = {}   # marca → cuándo se vio por primera vez con trozos y sin el 0


def _entire(got: dict[bytes, bytes], token: str) -> bool:
    first = got.get(_key(token, 0))
    return first is not None and all(_key(token, n) in got for n in range(min(HEAD.unpack_from(first)[0], PARTS_MAX)))


def _sweep(fd: int) -> None:
    """Los trozos de una intención que no llegó a estar entera (murió quien la anotaba) ocupan sitio: fuera, si sigue
    igual pasados LOOSE_S. Anotarla es cosa de milisegundos."""
    from arx.modules import bpflsm
    try:
        got = bpflsm.map_items(fd, KEY.size, VALUE, ENTRIES)
    except OSError:
        return
    now, parts = time.monotonic(), {}
    for k in got:
        t, n = KEY.unpack(k)
        parts.setdefault(t.hex(), []).append(n)
    parts = {t: ns for t, ns in parts.items() if not _entire(got, t)}
    for token in _loose.keys() - parts.keys():
        del _loose[token]
    old = [t for t in parts if now - _loose.setdefault(t, now) >= LOOSE_S]
    wfd = _open() if old else None
    if wfd is None:
        return
    try:
        for token in old:
            for n in parts[token]:
                bpflsm.map_delete(wfd, _key(token, n))
            del _loose[token]
    finally:
        os.close(wfd)


def ensure() -> bool:
    """El mapa, creado y fijado si falta, y sin trozos sueltos. True si está. Lo hacen el gate, al arrancar, y el
    guardián."""
    p = path()
    if p is None:
        return False
    fd = _open(write=False)
    if fd is None:
        from arx.modules import bpflsm, selfprotect
        if os.path.lexists(p) or not bpflsm.pin_root_ok(os.path.dirname(p)):
            return False
        with selfprotect.creating_bpf():
            try:
                fd = bpflsm.map_create(KEY.size, VALUE, ENTRIES, MAP_NAME)
            except OSError:
                return False
            try:
                bpflsm.obj_pin(fd, p)
            except OSError as e:
                if e.errno != errno.EEXIST:   # EEXIST: otro proceso de Arx lo fijó a la vez
                    return False
            finally:
                os.close(fd)
        return True
    try:
        _sweep(fd)
    finally:
        os.close(fd)
    return True


def where() -> tuple[int, int, int] | None:
    """(id del mapa, dispositivo, inodo de su nombre en bpffs), o None si no está."""
    p = path()
    fd = _open(write=False) if p else None
    if fd is None:
        return None
    from arx.modules import bpflsm
    try:
        st = os.lstat(p)
        return bpflsm.map_info(fd)["id"], st.st_dev, st.st_ino
    except OSError:
        return None
    finally:
        os.close(fd)


def _key(token: str, part: int) -> bytes:
    return KEY.pack(bytes.fromhex(token), part)


def put(token: str, raw: bytes) -> bool:
    """Anota una intención. False si no cupo (no queda nada de ella) o no hay mapa."""
    fd = _open()
    if fd is None:
        return False
    from arx.modules import bpflsm
    try:
        data = zlib.compress(raw, 6)
        room = VALUE - HEAD.size
        chunks = [data[i:i + room] for i in range(0, len(data), room)]
        if len(chunks) > PARTS_MAX or len(raw) > RAW_MAX:
            return False
        crc = zlib.crc32(data)
        try:
            for n in range(len(chunks) - 1, -1, -1):
                bpflsm.map_update(fd, _key(token, n),
                                  (HEAD.pack(len(chunks), len(chunks[n]), crc) + chunks[n]).ljust(VALUE, b"\0"))
            if len(chunks) > 1 and not _entire(bpflsm.map_items(fd, KEY.size, VALUE, ENTRIES), token):
                raise OSError(errno.EAGAIN, "a part was taken for a leftover")
        except OSError:
            for n in range(len(chunks)):
                bpflsm.map_delete(fd, _key(token, n))
            return False
        return True
    finally:
        os.close(fd)


def drop(token: str) -> None:
    fd = _open()
    if fd is None:
        return
    from arx.modules import bpflsm
    try:
        for n in range(PARTS_MAX):   # el 0 primero: sin él ya no hay intención
            if not bpflsm.map_delete(fd, _key(token, n)):
                break
    finally:
        os.close(fd)


def load() -> list[dict]:
    """Las intenciones que hay en el mapa: enteras, y cada una con su propia marca."""
    fd = _open(write=False)
    if fd is None:
        return []
    from arx.modules import bpflsm
    try:
        got = bpflsm.map_items(fd, KEY.size, VALUE, ENTRIES)
    except OSError:
        return []
    finally:
        os.close(fd)
    out = []
    for key in sorted(k for k in got if k[8:] == b"\0\0\0\0"):
        token = key[:8].hex()
        total, _, crc = HEAD.unpack_from(got[key])
        parts = [got.get(_key(token, n)) for n in range(min(total, PARTS_MAX))]
        if not parts or None in parts:
            continue
        data = b"".join(p[HEAD.size:HEAD.size + HEAD.unpack_from(p)[1]] for p in parts)
        if zlib.crc32(data) != crc:
            continue
        try:
            rec = json.loads(zlib.decompressobj().decompress(data, RAW_MAX))
        except (ValueError, zlib.error):
            continue
        if isinstance(rec, dict) and rec.get("intent") == token:
            out.append(rec)
    return out


def remove() -> None:
    """Fuera el mapa (al desinstalar): sin su nombre en bpffs, el núcleo lo suelta con el último descriptor."""
    p = path()
    if p is None:
        return
    fd = _open(write=False)
    if fd is None:
        return
    os.close(fd)
    with contextlib.suppress(OSError):
        treeops.remove(p)
