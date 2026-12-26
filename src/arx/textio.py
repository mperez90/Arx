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


def kernel_set(path, value) -> None:
    """Un valor en un fichero del núcleo (/proc, /sys, un cgroup): de una sola escritura y sin crearlo si no está. Lanza el
    OSError de lo que el núcleo no aceptó. Ahí no hay contenido a medias que cuidar: el núcleo lo toma entero o lo niega."""
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0))
    try:
        os.write(fd, str(value).encode("ascii"))
    finally:
        os.close(fd)
