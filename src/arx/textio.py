"""Arx · textio — cortar en líneas lo que escribe otro, solo por «\\n» (revisión de detección, N1).

`str.splitlines()` corta también en U+2028, U+2029, U+0085, \\x0b, \\x0c, \\x1c-\\x1e y en un «\\r» suelto, y abrir un
fichero en modo texto (o leer la salida de un programa con `text=True`) convierte cada «\\r» suelto en «\\n». Un log,
la salida de un programa o un fichero de /proc (el nombre de un cgroup, el de un proceso) pueden llevar cualquiera de
ellos dentro de UNA línea: con eso, quien los escribe parte su línea en dos y la segunda empieza donde él quiere (una
cabecera de Samba en la columna 0, una línea «0::/system.slice/…» de un cgroup). Lo que Arx lee de fuera se corta aquí,
como lo cortan quienes lo escriben: solo en «\\n» (y sin el «\\r» de un «\\r\\n»).
"""
from __future__ import annotations

import os
import struct
import sys


def textlines(text, keepends: bool = False) -> list:
    """Como `text.splitlines(keepends)`, para str o bytes, pero solo en «\\n»: el resto de separadores y un «\\r» suelto
    se quedan dentro de su línea."""
    if isinstance(text, (bytes, bytearray)):
        nl, cr = b"\n", b"\r"
    else:
        nl, cr = "\n", "\r"
    if keepends:
        parts = text.split(nl)
        out = [p + nl for p in parts[:-1]]
        if parts[-1]:
            out.append(parts[-1])
        return out
    parts = text.split(nl)
    if not parts[-1]:
        parts.pop()
    if cr in text:
        parts = [p[:-1] if p.endswith(cr) else p for p in parts]
    return parts


def textread(path, encoding: str | None = None, errors: str | None = None) -> str:
    """`Path(path).read_text(encoding, errors)` sin convertir un «\\r» suelto en «\\n» (lo que hace el modo texto al leer)."""
    with open(path, encoding=encoding, errors=errors, newline="\n") as f:
        return f.read()


def proc_table(path) -> str:
    """Una tabla de /proc de muchas líneas (mountinfo), entera; "" si no se puede leer. El núcleo entrega como mucho una
    página por lectura, así que una sola os.read, por grande que sea lo que pida, da solo las primeras."""
    try:
        return textread(path, "utf-8", "replace")
    except OSError:
        return ""


def mnt_id(path) -> int | None:
    """El `mnt_id:` de un fdinfo (el montaje de un descriptor); None si no se puede leer. De una sola lectura y sin las
    capas de open(): se pide por cada ruta que Arx comprueba. El núcleo lo escribe en las primeras líneas, antes de lo
    propio de cada tipo de descriptor."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            data = os.read(fd, 4096)
        finally:
            os.close(fd)
        return next((int(line.split()[1]) for line in data.split(b"\n") if line.startswith(b"mnt_id:")), None)
    except (OSError, ValueError, IndexError):
        return None


# statx (núcleo 4.11) da en la misma llamada el montaje del descriptor (stx_mnt_id, núcleo 5.8): el mismo número que
# fdinfo y que mountinfo, sin abrir nada. STATX_MNT_ID_UNIQUE es otra numeración: no se pide.
AT_NO_AUTOMOUNT, AT_EMPTY_PATH, AT_STATX_DONT_SYNC = 0x800, 0x1000, 0x4000
STATX_MNT_ID, STX_MNT_ID_AT = 0x1000, 0x90
SYS_STATX = {"x86_64": 332, "aarch64": 291, "riscv64": 291}      # para una libc que no traiga statx
_statx: list = []        # [función] la primera vez; [None] si este núcleo no da el montaje por statx


def _statx_call():
    """`f(fd, buf) -> 0` si statx contestó; None si aquí no hay statx."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    lib = ctypes.CDLL(None, use_errno=True)
    flags = AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_DONT_SYNC
    fn = getattr(lib, "statx", None)
    if fn is not None:
        fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
        return lambda fd, buf: fn(fd, b"", flags, 0, buf)
    nr = SYS_STATX.get(os.uname().machine)
    if nr is None:
        return None
    sc = lib.syscall
    return lambda fd, buf: sc(ctypes.c_long(nr), ctypes.c_int(fd), ctypes.c_char_p(b""), ctypes.c_int(flags),
                              ctypes.c_uint(0), buf)


def fd_mnt_id(fd: int, fdinfo: str | None = None) -> int | None:
    """El número del montaje de un descriptor (también O_PATH), preguntado cada vez: con statx, una sola llamada, y si el
    núcleo no lo da ahí o no contesta, por su fdinfo. No se pide ningún dato del fichero (máscara 0) ni se consulta a
    quien sirve ese sistema de ficheros: el montaje lo pone el núcleo."""
    try:
        if not _statx:
            _statx.append(_statx_call())
        if _statx[0] is not None:
            import ctypes
            buf = ctypes.create_string_buffer(256)
            if _statx[0](fd, buf) == 0:
                if struct.unpack_from("<I", buf, 0)[0] & STATX_MNT_ID:
                    return struct.unpack_from("<Q", buf, STX_MNT_ID_AT)[0]
                _statx[0] = None          # contestó sin él: un núcleo anterior al 5.8
    except (OSError, AttributeError, ImportError, TypeError, ValueError):
        pass
    return mnt_id(fdinfo or f"/proc/self/fdinfo/{fd}")


def kernel_set(path, value) -> None:
    """Un valor en un fichero del núcleo (/proc, /sys, un cgroup): de una sola escritura y sin crearlo si no está. Lanza el
    OSError de lo que el núcleo no aceptó. Ahí no hay contenido a medias que cuidar: el núcleo lo toma entero o lo niega."""
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0))
    try:
        os.write(fd, str(value).encode("ascii"))
    finally:
        os.close(fd)
